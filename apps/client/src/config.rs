//! 客户端配置支持 JSON、TOML 和逐文件校验的包含项。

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
use tunnel_device_identity::TransportToken;
use tunnel_protocol::{self as protocol, Kind, PrivateKind};

mod endpoints;
mod format;
pub mod plugins;
pub mod visitor_store;
pub use endpoints::{ensure_separate_endpoints, validate_endpoint};
use format::parse;
use plugins::{Plugin, Plugins};

const MAX_CONFIG_BYTES: u64 = 256 * 1024;
const MAX_INCLUDES: usize = 32;
const MAX_VISITORS: usize = 128;
const MAX_TARGETS: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Startup {
    pub endpoint: String,
    pub root: PathBuf,
    pub identity: PathBuf,
    pub transport_token: TransportToken,
    pub relay_endpoint: Option<String>,
    pub gateway_endpoint: Option<String>,
    pub visitor_store_file: Option<PathBuf>,
    pub plugins: Vec<Plugin>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MainFile {
    endpoint: String,
    root: PathBuf,
    identity: PathBuf,
    transport_token_file: PathBuf,
    relay_endpoint: Option<String>,
    gateway_endpoint: Option<String>,
    visitor_store_file: Option<PathBuf>,
    #[serde(default)]
    includes: Vec<PathBuf>,
    #[serde(default)]
    allow: Vec<SocketAddr>,
    #[serde(default)]
    visitors: Vec<VisitorInput>,
    #[serde(default)]
    plugins: Vec<Plugin>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Supplement {
    allow: Vec<SocketAddr>,
    visitors: Vec<VisitorInput>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VisitorInput {
    pub name: String,
    path: String,
    listen: SocketAddr,
    protocol: VisitorProtocol,
    secret_file: Option<PathBuf>,
    #[serde(default = "enabled")]
    pub enabled: bool,
    #[serde(skip)]
    source: VisitorSource,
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

    pub async fn route(self, path: String, file: Option<&Path>) -> Result<VisitRoute> {
        let private = match (self.private_kind(), file) {
            (Some(kind), Some(file)) => Some(PrivateVisit {
                kind,
                secret: read_private_key(file).await?,
            }),
            (Some(_), None) => bail!("私有访问需要配置访问密钥文件"),
            (None, Some(_)) => bail!("仅私有访问允许设置访问密钥文件"),
            (None, None) => None,
        };
        Ok(VisitRoute { path, private })
    }
}

const fn enabled() -> bool {
    true
}

pub struct Snapshot {
    pub startup: Startup,
    pub allow: HashSet<SocketAddr>,
    pub visitors: Vec<Visitor>,
    pub store_entries: Vec<VisitorInput>,
    pub plugins: Plugins,
}

pub async fn read(path: &Path) -> Result<Snapshot> {
    read_with_admin_token(path, None).await
}

pub async fn read_with_admin_token(path: &Path, admin_token: Option<&Path>) -> Result<Snapshot> {
    read_with_store(path, admin_token, None).await
}

pub async fn read_with_store(
    path: &Path,
    admin_token: Option<&Path>,
    proposed_store: Option<&[VisitorInput]>,
) -> Result<Snapshot> {
    let mut main: MainFile = parse(path).await?;
    validate_endpoint(&main.endpoint, false)?;
    if let Some(endpoint) = &main.gateway_endpoint {
        validate_endpoint(endpoint, false)?;
        ensure_separate_endpoints(&main.endpoint, endpoint)?;
    }
    if let Some(endpoint) = &main.relay_endpoint {
        validate_endpoint(endpoint, true)?;
        ensure_separate_endpoints(&main.endpoint, endpoint)?;
        if let Some(gateway) = &main.gateway_endpoint {
            ensure_separate_endpoints(gateway, endpoint)?;
        }
    }
    ensure!(main.includes.len() <= MAX_INCLUDES, "包含文件数超过 32");
    let directory = path.parent().context("配置文件缺少父目录")?;
    let transport_token_file = directory.join(&main.transport_token_file);
    let transport_token = TransportToken::load(&transport_token_file)
        .await
        .context("校验传输口令文件")?;
    resolve_secrets(&mut main.visitors, directory);
    let canonical_main = tokio::fs::canonicalize(path).await?;
    let mut seen = HashSet::from([canonical_main]);
    for include in main.includes {
        ensure!(include.is_relative(), "包含文件路径必须相对于主配置");
        let path = directory.join(&include);
        let canonical = tokio::fs::canonicalize(&path)
            .await
            .with_context(|| format!("无法解析包含文件 {}", path.display()))?;
        ensure!(seen.insert(canonical), "包含文件重复或形成自引用");
        let mut supplement: Supplement = parse(&path).await?;
        resolve_secrets(
            &mut supplement.visitors,
            path.parent().context("包含文件缺少父目录")?,
        );
        let source = VisitorSource::Include(include.into());
        for visitor in &mut supplement.visitors {
            visitor.source = source.clone();
        }
        main.allow.extend(supplement.allow);
        main.visitors.extend(supplement.visitors);
        ensure!(
            main.allow.len() <= MAX_TARGETS && main.visitors.len() <= MAX_VISITORS,
            "配置中的目标或访问者数量超出上限"
        );
    }
    let store_file = match main.visitor_store_file {
        Some(path) => Some(visitor_store::resolve(&directory.join(path)).await?),
        None => None,
    };
    let store_entries = match (&store_file, proposed_store) {
        (Some(_), Some(proposed)) => proposed.to_vec(),
        (Some(path), None) => visitor_store::read(path).await?,
        (None, None) => Vec::new(),
        (None, Some(_)) => bail!("配置未启用本地访问者存储"),
    };
    let identity = directory.join(&main.identity);
    let root = directory.join(main.root);
    let mut protected = vec![identity.clone(), transport_token_file, root.clone()];
    protected.extend(admin_token.map(Path::to_path_buf));
    if let Some(store_file) = &store_file {
        let parent = visitor_store::parent(store_file);
        let mut reserved: Vec<_> = seen.into_iter().collect();
        reserved.extend(protected.iter().cloned());
        let mut reserved_store = reserved.clone();
        reserved_store.extend(
            main.visitors
                .iter()
                .filter_map(|visitor| visitor.secret_file.clone()),
        );
        visitor_store::validate_store_path(store_file, &reserved_store).await?;
        protected.push(parent.to_path_buf());
        ensure!(
            store_entries.len() + main.visitors.len() <= MAX_VISITORS,
            "访问者数量超过 {MAX_VISITORS}"
        );
        for mut visitor in store_entries.iter().cloned() {
            visitor.source = VisitorSource::Store;
            if let Some(secret) = visitor.secret_file.as_mut() {
                *secret = visitor_store::resolve_secret(parent, secret, &reserved).await?;
            }
            main.visitors.push(visitor);
        }
    }
    ensure!(main.allow.len() <= MAX_TARGETS, "目标数量超过 4096");
    ensure!(main.visitors.len() <= MAX_VISITORS, "访问者数量超过 128");
    let mut allow = HashSet::new();
    for target in main.allow {
        protocol::validate_target(target)?;
        ensure!(allow.insert(target), "目标重复：{target}");
    }
    let mut names = HashSet::new();
    let mut listeners = HashSet::new();
    let mut visitors = Vec::with_capacity(main.visitors.len());
    for visitor in &main.visitors {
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
            VisitRoute {
                path: visitor.path.clone(),
                private: None,
            }
        } else {
            visitor
                .protocol
                .route(visitor.path.clone(), visitor.secret_file.as_deref())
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
    protected.extend(
        main.visitors
            .iter()
            .filter_map(|visitor| visitor.secret_file.clone()),
    );
    let plugins = Plugins::prepare(&mut main.plugins, directory, &listeners, &protected).await?;
    allow.extend(plugins.addresses());
    ensure!(allow.len() <= MAX_TARGETS, "目标数量超过 4096");
    ensure!(
        allow.is_empty() || main.relay_endpoint.is_some(),
        "提供端需要配置独立 relay_endpoint"
    );
    ensure!(
        !visitors.iter().any(|visitor| visitor.enabled) || main.gateway_endpoint.is_some(),
        "启用的访问者需要配置独立 gateway_endpoint"
    );
    Ok(Snapshot {
        startup: Startup {
            endpoint: main.endpoint,
            root,
            identity,
            transport_token,
            relay_endpoint: main.relay_endpoint,
            gateway_endpoint: main.gateway_endpoint,
            visitor_store_file: store_file,
            plugins: main.plugins,
        },
        allow,
        visitors,
        store_entries,
        plugins,
    })
}

fn resolve_secrets(visitors: &mut [VisitorInput], base: &Path) {
    for visitor in visitors {
        if let Some(file) = visitor.secret_file.as_mut() {
            *file = base.join(&*file);
        }
    }
}

async fn read_private_key(path: &Path) -> Result<String> {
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
