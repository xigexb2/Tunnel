//! 客户端配置支持 JSON、TOML 和逐文件校验的包含项。

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::{
    collections::HashSet,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use tunnel_device_identity::{DialConfig, TransportToken};

mod endpoints;
mod format;
pub mod plugins;
pub mod provider_store;
mod store_file;
pub mod virtual_net;
pub mod visitor_store;
mod visitors;
pub use endpoints::{
    ensure_separate_endpoints, validate_endpoint, validate_enrollment_endpoint,
    validate_gateway_endpoint, validate_relay_endpoints,
};
use format::parse;
use plugins::{Plugin, Plugins};
use provider_store::{Source, TargetInput, Targets};
pub use store_file::PendingWrite;
use visitors::resolve_secrets;
pub use visitors::{Visitor, VisitorFallbackInput, VisitorInput, VisitorProtocol, VisitorSource};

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
    pub dial: DialConfig,
    pub relay_endpoint: Option<String>,
    pub relay_endpoints: Vec<String>,
    pub relay_pool_size: u8,
    pub relay_features: tunnel_client_runtime::RelayFeatures,
    pub gateway_endpoint: Option<String>,
    pub visitor_store_file: Option<PathBuf>,
    pub provider_store_file: Option<PathBuf>,
    pub provider_store_scope: HashSet<SocketAddr>,
    pub plugins: Vec<Plugin>,
    pub virtual_networks: virtual_net::Version,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MainFile {
    endpoint: String,
    root: PathBuf,
    identity: PathBuf,
    transport_token_file: PathBuf,
    #[serde(default)]
    dial: DialConfig,
    relay_endpoint: Option<String>,
    #[serde(default)]
    relay_endpoints: Vec<String>,
    #[serde(default)]
    relay_pool_size: u8,
    #[serde(default)]
    relay_multiplex: bool,
    #[serde(default)]
    relay_compression: bool,
    gateway_endpoint: Option<String>,
    visitor_store_file: Option<PathBuf>,
    provider_store_file: Option<PathBuf>,
    #[serde(default)]
    provider_store_allow: Vec<SocketAddr>,
    #[serde(default)]
    includes: Vec<PathBuf>,
    #[serde(default)]
    allow: Vec<SocketAddr>,
    #[serde(default)]
    visitors: Vec<VisitorInput>,
    #[serde(default)]
    plugins: Vec<Plugin>,
    #[serde(default)]
    virtual_networks: Vec<virtual_net::Input>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Supplement {
    allow: Vec<SocketAddr>,
    visitors: Vec<VisitorInput>,
}

pub struct Snapshot {
    pub startup: Startup,
    pub allow: HashSet<SocketAddr>,
    pub visitors: Vec<Visitor>,
    pub store_entries: Vec<VisitorInput>,
    pub targets: Targets,
    pub provider_entries: Vec<TargetInput>,
    pub plugins: Plugins,
    pub virtual_networks: virtual_net::Prepared,
}

pub async fn read(path: &Path) -> Result<Snapshot> {
    read_with_admin_token(path, None).await
}

pub async fn read_with_admin_token(path: &Path, admin_token: Option<&Path>) -> Result<Snapshot> {
    read_with_store(path, admin_token, StoreProposal::None).await
}

pub enum StoreProposal<'a> {
    None,
    Visitors(&'a [VisitorInput]),
    ProviderTargets(&'a [TargetInput]),
}

pub async fn read_with_store(
    path: &Path,
    admin_token: Option<&Path>,
    proposed_store: StoreProposal<'_>,
) -> Result<Snapshot> {
    let mut main: MainFile = parse(path).await?;
    main.dial.validate()?;
    validate_endpoint(&main.endpoint, false)?;
    if let Some(endpoint) = &main.gateway_endpoint {
        validate_gateway_endpoint(endpoint)?;
        ensure_separate_endpoints(&main.endpoint, endpoint)?;
    }
    validate_relay_endpoints(
        &main.dial,
        &main.endpoint,
        main.gateway_endpoint.as_deref(),
        main.relay_endpoint.as_deref(),
        &main.relay_endpoints,
    )?;
    ensure!(
        main.relay_pool_size <= tunnel_client_runtime::MAX_RELAY_POOL_SIZE
            && (main.relay_pool_size == 0 || main.relay_endpoint.is_some()),
        "工作连接池需要配置独立中继，容量取值为 0–8"
    );
    ensure!(
        main.relay_endpoint.is_some() || (!main.relay_multiplex && !main.relay_compression),
        "工作中继功能需要配置默认中继"
    );
    ensure!(main.includes.len() <= MAX_INCLUDES, "包含文件数超过 32");
    let directory = path.parent().context("配置文件缺少父目录")?;
    let transport_token_file = directory.join(&main.transport_token_file);
    let transport_token = TransportToken::load(&transport_token_file)
        .await
        .context("校验传输口令文件")?;
    resolve_secrets(&mut main.visitors, directory);
    let canonical_main = tokio::fs::canonicalize(path).await?;
    let mut seen = HashSet::from([canonical_main]);
    let mut targets = Targets::new();
    provider_store::add_file(&mut targets, main.allow, Source::Main)?;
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
        provider_store::add_file(&mut targets, supplement.allow, Source::Include)?;
        main.visitors.extend(supplement.visitors);
        ensure!(
            main.visitors.len() <= MAX_VISITORS,
            "配置中的访问者数量超出上限"
        );
    }
    let store_file = match main.visitor_store_file {
        Some(path) => Some(visitor_store::resolve(&directory.join(path)).await?),
        None => None,
    };
    let store_entries = match (&store_file, &proposed_store) {
        (Some(_), StoreProposal::Visitors(proposed)) => proposed.to_vec(),
        (Some(path), _) => visitor_store::read(path).await?,
        (None, StoreProposal::Visitors(_)) => bail!("配置未启用本地访问者存储"),
        (None, _) => Vec::new(),
    };
    let provider_store_file = match main.provider_store_file {
        Some(path) => Some(provider_store::resolve(&directory.join(path)).await?),
        None => None,
    };
    let provider_store_scope = provider_store::scope(main.provider_store_allow)?;
    ensure!(
        provider_store_file.is_some() || provider_store_scope.is_empty(),
        "provider_store_allow 需要配置 provider_store_file"
    );
    ensure!(
        provider_store_file.is_none() || main.relay_endpoint.is_some(),
        "启用本地提供端目标存储需要配置独立 relay_endpoint"
    );
    let provider_entries = match (&provider_store_file, proposed_store) {
        (Some(_), StoreProposal::ProviderTargets(proposed)) => proposed.to_vec(),
        (Some(path), _) => provider_store::read(path).await?,
        (None, StoreProposal::ProviderTargets(_)) => bail!("配置未启用本地提供端目标存储"),
        (None, _) => Vec::new(),
    };
    let identity = directory.join(&main.identity);
    let root = directory.join(main.root);
    let mut protected = vec![identity.clone(), transport_token_file, root.clone()];
    protected.extend(admin_token.map(Path::to_path_buf));
    virtual_net::resolve_paths(&mut main.virtual_networks, directory);
    protected.extend(
        main.virtual_networks
            .iter()
            .flat_map(virtual_net::Input::files)
            .cloned(),
    );
    let mut reserved: Vec<_> = seen.into_iter().collect();
    reserved.extend(protected.iter().cloned());
    if let Some(store_file) = &store_file {
        let parent = store_file::parent(store_file);
        let mut secret_reserved = reserved.clone();
        secret_reserved.extend(provider_store_file.iter().cloned());
        let mut reserved_store = secret_reserved.clone();
        reserved_store.extend(
            main.visitors
                .iter()
                .flat_map(VisitorInput::secret_files)
                .cloned(),
        );
        visitor_store::validate_store_path(store_file, &reserved_store).await?;
        protected.push(parent.to_path_buf());
        ensure!(
            store_entries.len() + main.visitors.len() <= MAX_VISITORS,
            "访问者数量超过 {MAX_VISITORS}"
        );
        for mut visitor in store_entries.iter().cloned() {
            visitor.source = VisitorSource::Store;
            for secret in visitor.secret_files_mut() {
                *secret = visitor_store::resolve_secret(parent, secret, &secret_reserved).await?;
            }
            main.visitors.push(visitor);
        }
    }
    ensure!(main.visitors.len() <= MAX_VISITORS, "访问者数量超过 128");
    let (visitors, listeners) = visitors::prepare(&main.visitors).await?;
    let visitor_secrets = main
        .visitors
        .iter()
        .flat_map(VisitorInput::secret_files)
        .cloned();
    protected.extend(visitor_secrets.clone());
    if let Some(path) = &provider_store_file {
        reserved.extend(visitor_secrets);
        reserved.extend(store_file.iter().cloned());
        reserved.extend(provider_store::plugin_paths(directory, &main.plugins));
        provider_store::validate_store_path(path, &reserved).await?;
        protected.push(store_file::parent(path).to_path_buf());
    }
    let plugins = Plugins::prepare(&mut main.plugins, directory, &listeners, &protected).await?;
    let virtual_networks = virtual_net::Prepared::load(
        &main.virtual_networks,
        &listeners,
        plugins.addresses(),
        main.gateway_endpoint.is_some(),
    )
    .await?;
    let targets = provider_store::merge(
        targets,
        plugins.addresses().chain(virtual_networks.addresses()),
        &provider_entries,
        &provider_store_scope,
    )?;
    let allow = targets
        .values()
        .filter_map(|target| target.enabled.then_some(target.target))
        .collect::<HashSet<_>>();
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
            dial: main.dial,
            relay_endpoint: main.relay_endpoint,
            relay_endpoints: main.relay_endpoints,
            relay_pool_size: main.relay_pool_size,
            relay_features: tunnel_client_runtime::RelayFeatures {
                multiplex: main.relay_multiplex,
                compression: main.relay_compression,
            },
            gateway_endpoint: main.gateway_endpoint,
            visitor_store_file: store_file,
            provider_store_file,
            provider_store_scope,
            plugins: main.plugins,
            virtual_networks: virtual_networks.version(&main.virtual_networks),
        },
        allow,
        visitors,
        store_entries,
        targets,
        provider_entries,
        plugins,
        virtual_networks,
    })
}
