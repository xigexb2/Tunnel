//! 本地提供端目标及其持久化定义

use super::{MAX_TARGETS, format, plugins::Plugin, store_file};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    fs::File,
    io::ErrorKind,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use tunnel_protocol::{mapping_source::Publish, validate_target};

const LABEL: &str = "本地提供端目标存储";
const VERSION: u32 = 1;

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetInput {
    pub target: SocketAddr,
    #[serde(default = "enabled")]
    pub enabled: bool,
}

const fn enabled() -> bool {
    true
}

/// 目标的权属决定本地管理接口能否修改它
#[derive(Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Main,
    Include,
    Plugin,
    Store,
}

#[derive(Clone, Copy, Eq, PartialEq, Serialize)]
pub struct Target {
    pub target: SocketAddr,
    pub enabled: bool,
    pub source: Source,
}

pub type Targets = BTreeMap<SocketAddr, Target>;

pub(super) fn add_file(
    targets: &mut Targets,
    addresses: Vec<SocketAddr>,
    source: Source,
) -> Result<()> {
    ensure!(
        targets.len() + addresses.len() <= MAX_TARGETS,
        "目标数量超过 {MAX_TARGETS}"
    );
    for target in addresses {
        validate_target(target)?;
        let record = Target {
            target,
            enabled: true,
            source,
        };
        ensure!(
            targets.insert(target, record).is_none(),
            "目标重复：{target}"
        );
    }
    Ok(())
}

/// 仅将主配置明确委托的地址纳入可编辑范围
pub(super) fn scope(addresses: Vec<SocketAddr>) -> Result<HashSet<SocketAddr>> {
    ensure!(
        addresses.len() <= MAX_TARGETS,
        "本地提供端目标存储的可编辑地址超过 {MAX_TARGETS}"
    );
    let mut scope = HashSet::with_capacity(addresses.len());
    for address in addresses {
        validate_target(address)?;
        ensure!(scope.insert(address), "可编辑目标地址重复：{address}");
    }
    Ok(scope)
}

pub(super) fn merge(
    mut targets: Targets,
    plugins: impl Iterator<Item = SocketAddr>,
    entries: &[TargetInput],
    scope: &HashSet<SocketAddr>,
) -> Result<Targets> {
    for target in plugins {
        // 保留同时由静态 allow 声明的插件地址，二者均不可由管理 API 修改
        targets.entry(target).or_insert(Target {
            target,
            enabled: true,
            source: Source::Plugin,
        });
    }
    ensure!(
        targets.len() + entries.len() <= MAX_TARGETS,
        "目标数量超过 {MAX_TARGETS}"
    );
    for &TargetInput { target, enabled } in entries {
        validate_target(target)?;
        ensure!(scope.contains(&target), "目标不在本地存储的可编辑范围内");
        let record = Target {
            target,
            enabled,
            source: Source::Store,
        };
        ensure!(
            targets.insert(target, record).is_none(),
            "目标重复：{target}"
        );
    }
    Ok(targets)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Document {
    version: u32,
    targets: Vec<TargetInput>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) mappings: BTreeMap<String, LocalPublication>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LocalPublication {
    pub publication: Publish,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
}

pub(super) async fn resolve(path: &Path) -> Result<PathBuf> {
    store_file::resolve(path, LABEL).await
}

pub(super) async fn validate_store_path(path: &Path, reserved: &[PathBuf]) -> Result<()> {
    store_file::validate_store_path(path, reserved, LABEL).await
}

/// 避免本地管理写入覆盖任何插件依赖的文件或套接字
pub(super) fn plugin_paths(base: &Path, plugins: &[Plugin]) -> Vec<PathBuf> {
    plugins
        .iter()
        .flat_map(|plugin| match plugin {
            Plugin::StaticFile {
                local_path,
                http_password_file,
                ..
            } => [Some(local_path), http_password_file.as_ref(), None],
            Plugin::UnixDomainSocket { unix_path, .. } => [Some(unix_path), None, None],
            Plugin::HttpProxy {
                http_password_file, ..
            }
            | Plugin::Socks5 {
                password_file: http_password_file,
                ..
            } => [Some(http_password_file), None, None],
            Plugin::Http2https { tls_ca_file, .. } => [Some(tls_ca_file), None, None],
            Plugin::Https2http {
                tls_cert_file,
                tls_key_file,
                ..
            }
            | Plugin::Tls2raw {
                tls_cert_file,
                tls_key_file,
                ..
            } => [Some(tls_cert_file), Some(tls_key_file), None],
            Plugin::Https2https {
                tls_cert_file,
                tls_key_file,
                tls_ca_file,
                ..
            } => [Some(tls_cert_file), Some(tls_key_file), Some(tls_ca_file)],
            Plugin::Http2http { .. } => [None; 3],
        })
        .flatten()
        .map(|path| base.join(path))
        .collect()
}

pub async fn claim(path: &Path) -> Result<File> {
    store_file::claim(path, LABEL).await
}

pub async fn read(path: &Path) -> Result<Vec<TargetInput>> {
    Ok(read_document(path).await?.targets)
}

pub(crate) async fn read_document(path: &Path) -> Result<Document> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(metadata) => ensure!(metadata.is_file(), "{LABEL}必须为普通文件"),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok(Document {
                version: VERSION,
                targets: Vec::new(),
                mappings: BTreeMap::new(),
            });
        }
        Err(error) => return Err(error).with_context(|| format!("读取{LABEL}")),
    }
    let doc: Document = format::parse(path).await?;
    ensure!(doc.version == VERSION, "{LABEL}版本不受支持");
    ensure!(doc.targets.len() <= MAX_TARGETS, "{LABEL}超过数量上限");
    ensure!(doc.mappings.len() <= 128, "{LABEL}超过映射数量上限");
    for (path, record) in &doc.mappings {
        ensure!(path == &record.publication.path, "{LABEL}的映射路径不匹配");
        record.publication.validate()?;
        ensure!(
            record.revision.is_none_or(|revision| {
                record.publication.expected_revision.checked_add(1) == Some(revision)
            }),
            "{LABEL}的映射回执版本无效"
        );
    }
    Ok(doc)
}

pub async fn stage(path: &Path, targets: &[TargetInput]) -> Result<store_file::PendingWrite> {
    let mut document = read_document(path).await?;
    document.targets = targets.to_vec();
    stage_document(path, &document).await
}

pub(crate) async fn stage_document(
    path: &Path,
    document: &Document,
) -> Result<store_file::PendingWrite> {
    let bytes = serde_json::to_vec(document)?;
    store_file::stage(path, bytes, LABEL).await
}
