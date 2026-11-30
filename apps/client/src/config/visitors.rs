//! 校验访问者定义及密钥，生成可应用的本地监听配置

use anyhow::{Context, Result, bail, ensure};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{fs::File, io::AsyncReadExt};
use tunnel_client_runtime::{PrivateVisit, VisitRoute};
use tunnel_protocol::{self as protocol, Kind, PrivateKind};

pub(super) type ListenerKey = (&'static str, SocketAddr);

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VisitorInput {
    pub name: String,
    path: String,
    listen: SocketAddr,
    protocol: VisitorProtocol,
    secret_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fallback: Option<VisitorFallbackInput>,
    #[serde(default = "enabled")]
    pub enabled: bool,
    #[serde(skip)]
    pub(super) source: VisitorSource,
}

impl VisitorInput {
    pub(super) fn secret_files(&self) -> impl Iterator<Item = &PathBuf> + Clone {
        self.secret_file
            .iter()
            .chain(self.fallback.iter().map(|fallback| &fallback.secret_file))
    }

    pub(super) fn secret_files_mut(&mut self) -> impl Iterator<Item = &mut PathBuf> {
        self.secret_file.iter_mut().chain(
            self.fallback
                .iter_mut()
                .map(|fallback| &mut fallback.secret_file),
        )
    }
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VisitorFallbackInput {
    pub path: String,
    pub secret_file: PathBuf,
    pub direct_timeout_ms: Option<u64>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Visitor {
    pub name: String,
    pub route: std::sync::Arc<VisitRoute>,
    pub listen: SocketAddr,
    pub protocol: VisitorProtocol,
    pub enabled: bool,
    pub source: VisitorSource,
}

/// 保存访问者在当前配置快照中的来源
#[derive(Clone, Default, PartialEq, Eq)]
pub enum VisitorSource {
    #[default]
    Main,
    Include(Arc<Path>),
    Store,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum VisitorProtocol {
    Tcp,
    Udp,
    Stcp,
    Sudp,
    Xtcp,
}

impl VisitorProtocol {
    pub const fn transport(self) -> Kind {
        match self {
            Self::Udp | Self::Sudp => Kind::Udp,
            Self::Tcp | Self::Stcp | Self::Xtcp => Kind::Tcp,
        }
    }

    fn private_kind(self) -> Option<PrivateKind> {
        match self {
            Self::Tcp | Self::Udp => None,
            Self::Stcp => Some(PrivateKind::Stcp),
            Self::Sudp => Some(PrivateKind::Sudp),
            Self::Xtcp => Some(PrivateKind::Xtcp),
        }
    }

    pub async fn route(
        self,
        path: String,
        file: Option<&Path>,
        fallback: Option<&VisitorFallbackInput>,
    ) -> Result<VisitRoute> {
        self.validate_fallback(&path, fallback)?;
        let private = match (self.private_kind(), file) {
            (Some(kind), Some(file)) => Some(PrivateVisit {
                kind,
                secret: read_private_key(file).await?,
            }),
            (Some(_), None) => bail!("私有访问需要配置访问密钥文件"),
            (None, Some(_)) => bail!("仅私有访问允许设置访问密钥文件"),
            (None, None) => None,
        };
        let route = VisitRoute::new(path, private);
        let Some(fallback) = fallback else {
            return Ok(route);
        };
        let secret = read_private_key(&fallback.secret_file)
            .await
            .context("备用访问密钥无效")?;
        route.with_xtcp_fallback(fallback.path.clone(), secret, fallback.direct_timeout_ms)
    }

    fn validate_fallback(self, path: &str, fallback: Option<&VisitorFallbackInput>) -> Result<()> {
        if let Some(fallback) = fallback {
            ensure!(self == Self::Xtcp, "仅 XTCP 允许配置备用访问路径");
            VisitRoute::validate_fallback(path, &fallback.path, fallback.direct_timeout_ms)?;
        }
        Ok(())
    }
}

const fn enabled() -> bool {
    true
}

pub(super) async fn prepare(
    inputs: &[VisitorInput],
) -> Result<(Vec<Visitor>, HashSet<ListenerKey>)> {
    let mut names = HashSet::new();
    let mut listeners = HashSet::new();
    let mut visitors = Vec::with_capacity(inputs.len());
    for visitor in inputs {
        ensure!(
            !visitor.name.trim().is_empty()
                && visitor.name.len() <= 128
                && !visitor.name.chars().any(char::is_control),
            "访问者名称无效"
        );
        ensure!(
            names.insert(&visitor.name),
            "访问者名称重复：{}",
            visitor.name
        );
        protocol::validate_path(&visitor.path)?;
        ensure!(
            visitor.listen.ip().is_loopback() && visitor.listen.port() != 0,
            "访问者 {} 必须监听非零回环端口",
            visitor.name
        );
        ensure!(
            !visitor.enabled
                || listeners.insert((visitor.protocol.transport().name(), visitor.listen)),
            "访问者 {} 的协议和监听地址已使用",
            visitor.name
        );
        let route = if !visitor.enabled && visitor.protocol.private_kind().is_some() {
            visitor
                .protocol
                .validate_fallback(&visitor.path, visitor.fallback.as_ref())?;
            VisitRoute::new(visitor.path.clone(), None)
        } else {
            visitor
                .protocol
                .route(
                    visitor.path.clone(),
                    visitor.secret_file.as_deref(),
                    visitor.fallback.as_ref(),
                )
                .await
                .with_context(|| format!("访问者 {} 的授权配置无效", visitor.name))?
        };
        visitors.push(Visitor {
            name: visitor.name.clone(),
            route: std::sync::Arc::new(route),
            listen: visitor.listen,
            protocol: visitor.protocol,
            enabled: visitor.enabled,
            source: visitor.source.clone(),
        });
    }
    Ok((visitors, listeners))
}

pub(super) fn resolve_secrets(visitors: &mut [VisitorInput], base: &Path) {
    for file in visitors.iter_mut().flat_map(VisitorInput::secret_files_mut) {
        *file = base.join(&*file);
    }
}

pub(super) async fn read_private_key(path: &Path) -> Result<String> {
    ensure!(
        tokio::fs::metadata(path).await?.is_file(),
        "访问密钥必须存放在普通文件"
    );
    let file = File::open(path).await.context("无法打开访问密钥文件")?;
    ensure!(
        file.metadata().await?.is_file(),
        "访问密钥必须存放在普通文件"
    );
    let mut text = String::new();
    file.take(65)
        .read_to_string(&mut text)
        .await
        .context("无法读取访问密钥文件")?;
    let secret = text.trim_end_matches(['\r', '\n']);
    ensure!(
        text.len() <= 64 && protocol::valid_private_secret(secret),
        "访问密钥格式无效"
    );
    Ok(secret.to_owned())
}
