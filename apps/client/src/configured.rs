//! 管理客户端本地许可和访问者监听的已应用快照

use crate::config::{
    self, PendingWrite, Snapshot, Startup, Visitor, VisitorInput,
    plugins::Plugins,
    provider_store::{self, TargetInput, Targets},
    visitor_store,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Mutex, watch},
    task::JoinHandle,
};
use tunnel_client_runtime::{VisitRoute, VisitorListener, service_with_reload};
use tunnel_device_identity::{ActiveIdentity, Config};

mod api;
mod local_auth;
mod management_client;
mod provider_mappings;
mod provider_targets;
mod visitor_writes;
mod visitors;
use api::{Api, ApiState, authenticate, bad_config};
use local_auth::{digest, read_token, validate_admin};
pub use management_client::call;

type ListenerKey = (&'static str, SocketAddr);

struct Binding {
    route: watch::Sender<Arc<VisitRoute>>,
    task: JoinHandle<()>,
}

impl Drop for Binding {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Applied {
    revision: u64,
    visitors: Vec<Visitor>,
    store_entries: Vec<VisitorInput>,
    targets: Targets,
    provider_entries: Vec<TargetInput>,
    bindings: HashMap<ListenerKey, Binding>,
}

struct Supervisor {
    file: PathBuf,
    admin_token_file: Option<PathBuf>,
    startup: Startup,
    _store_locks: Vec<std::fs::File>,
    business: Option<Config>,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
    allow: watch::Sender<Arc<HashSet<SocketAddr>>>,
    online: watch::Receiver<bool>,
    reload_gate: Mutex<()>,
    applied: Mutex<Applied>,
}

impl Supervisor {
    async fn apply(&self, candidate: Snapshot, persist: Option<PendingWrite>) -> Result<u64> {
        ensure!(
            candidate.startup == self.startup,
            "入口、根证书、设备身份、传输口令、拨号策略、本地存储设置、插件或虚拟网络变更需要重启客户端"
        );
        let mut current = self.applied.lock().await;
        let same = current.revision != 0
            && current.visitors == candidate.visitors
            && current.store_entries == candidate.store_entries
            && current.targets == candidate.targets
            && current.provider_entries == candidate.provider_entries
            && current
                .bindings
                .values()
                .all(|binding| !binding.task.is_finished());
        if same {
            return Ok(current.revision);
        }

        // 先预留每个新增端口。一处绑定失败时释放候选套接字，保留现行配置。
        let mut reserved = HashMap::new();
        for visitor in candidate.visitors.iter().filter(|visitor| visitor.enabled) {
            let key = listener_key(visitor);
            if current
                .bindings
                .get(&key)
                .is_some_and(|binding| !binding.task.is_finished())
            {
                continue;
            }
            let listener = VisitorListener::bind(visitor.listen, visitor.protocol.transport())
                .await
                .with_context(|| format!("访问者 {} 绑定 {} 失败", visitor.name, visitor.listen))?;
            reserved.insert(key, listener);
        }
        let revision = current
            .revision
            .checked_add(1)
            .context("配置版本超出上限")?;
        let business = if candidate.visitors.iter().any(|visitor| visitor.enabled) {
            Some(self.business.clone().context("启用的访问者缺少独立入口")?)
        } else {
            None
        };
        if let Some(pending) = persist {
            pending.commit().await?;
        }
        let mut next = HashMap::new();
        for visitor in candidate.visitors.iter().filter(|visitor| visitor.enabled) {
            let key = listener_key(visitor);
            let binding = if let Some(listener) = reserved.remove(&key) {
                let (route, receiver) = watch::channel(visitor.route.clone());
                let (business, identity, name) = (
                    business.clone().expect("已验证独立访问者入口"),
                    self.identity.clone(),
                    visitor.name.clone(),
                );
                let task = tokio::spawn(async move {
                    if let Err(error) = listener.serve(business, identity, receiver).await {
                        tracing::error!(%name, %error, "访问者监听已退出");
                    }
                });
                Binding { route, task }
            } else {
                let binding = current.bindings.remove(&key).expect("已预留或保留监听");
                if **binding.route.borrow() != *visitor.route {
                    binding.route.send_replace(visitor.route.clone());
                }
                binding
            };
            next.insert(key, binding);
        }
        self.allow.send_replace(Arc::new(candidate.allow));
        *current = Applied {
            revision,
            visitors: candidate.visitors,
            store_entries: candidate.store_entries,
            targets: candidate.targets,
            provider_entries: candidate.provider_entries,
            bindings: next,
        };
        Ok(revision)
    }

    async fn summary(&self) -> Value {
        let current = self.applied.lock().await;
        let mut allowed: Vec<_> = self.allow.borrow().iter().copied().collect();
        allowed.sort_unstable();
        let visitors: Vec<_> = current
            .visitors
            .iter()
            .map(|visitor| visitors::summary(&current, visitor))
            .collect();
        json!({ "revision": current.revision, "control_online": *self.online.borrow(),
            "certificate_expires_at": self.identity.borrow().identity.expires_at, "allow": allowed,
            "visitors": visitors })
    }
}

fn listener_key(visitor: &Visitor) -> ListenerKey {
    (visitor.protocol.transport().name(), visitor.listen)
}

pub async fn run(
    file: PathBuf,
    admin: Option<SocketAddr>,
    token_file: Option<PathBuf>,
) -> Result<()> {
    let file = if file.is_absolute() {
        file
    } else {
        std::env::current_dir()?.join(file)
    };
    let mut candidate = config::read_with_admin_token(&file, token_file.as_deref()).await?;
    let mut store_locks = Vec::new();
    let visitor_path = candidate.startup.visitor_store_file.clone();
    let provider_path = candidate.startup.provider_store_file.clone();
    if let Some(path) = &visitor_path {
        store_locks.push(visitor_store::claim(path).await?);
    }
    if let Some(path) = &provider_path {
        store_locks.push(provider_store::claim(path).await?);
    }
    if !store_locks.is_empty() {
        candidate = config::read_with_admin_token(&file, token_file.as_deref()).await?;
        ensure!(
            candidate.startup.visitor_store_file == visitor_path
                && candidate.startup.provider_store_file == provider_path,
            "启动期间本地存储路径发生变更"
        );
    }
    let control = Config {
        endpoint: candidate.startup.endpoint.clone(),
        root: tokio::fs::read_to_string(&candidate.startup.root)
            .await
            .context("读取根证书")?,
        directory: candidate.startup.identity.clone(),
        transport_token: candidate.startup.transport_token.clone(),
        dial: candidate.startup.dial.clone(),
    };
    let relay = candidate.startup.relay_endpoint.clone().map(|endpoint| {
        tunnel_client_runtime::RelayOptions {
            endpoint,
            additional_endpoints: candidate.startup.relay_endpoints.clone(),
            pool_size: candidate.startup.relay_pool_size,
            features: candidate.startup.relay_features,
        }
    });
    let business = candidate
        .startup
        .gateway_endpoint
        .clone()
        .map(|endpoint| Config {
            endpoint,
            ..control.clone()
        });
    let startup = candidate.startup.clone();
    let (identity, observer) = watch::channel(Arc::new(control.load()?));
    let (allow, allowed) = watch::channel(Arc::new(HashSet::new()));
    let (online, observed_online) = watch::channel(false);
    let (shutdown, requested) = watch::channel(false);
    let supervisor = Arc::new(Supervisor {
        file,
        admin_token_file: token_file.clone(),
        startup,
        _store_locks: store_locks,
        business,
        identity: observer,
        allow,
        online: observed_online,
        reload_gate: Mutex::new(()),
        applied: Mutex::new(Applied {
            revision: 0,
            visitors: Vec::new(),
            store_entries: Vec::new(),
            targets: Targets::new(),
            provider_entries: Vec::new(),
            bindings: HashMap::new(),
        }),
    });
    let management = match (admin, token_file) {
        (Some(address), Some(token_file)) => {
            validate_admin(address)?;
            let token_digest = digest(&read_token(&token_file).await?);
            let listener = TcpListener::bind(address)
                .await
                .context("绑定客户端本地管理入口")?;
            let router = api::router(supervisor.clone(), token_digest, shutdown);
            Some((listener, router))
        }
        (None, None) => None,
        _ => bail!("本地管理地址与令牌文件需要同时设置"),
    };
    let plugins = std::mem::take(&mut candidate.plugins).bind().await?;
    let virtual_networks = std::mem::take(&mut candidate.virtual_networks).bind()?;
    let virtual_networks =
        virtual_networks.serve(supervisor.business.clone(), supervisor.identity.clone());
    supervisor.apply(candidate, None).await?;
    let serve = async {
        if let Some((listener, router)) = management {
            tracing::info!(addr = %listener.local_addr()?, "客户端本地管理入口已就绪");
            let drain = requested.clone();
            let server = async move {
                axum::serve(listener, router)
                    .with_graceful_shutdown(wait_for_stop(drain))
                    .await
            };
            tokio::pin!(server);
            tokio::select! {
                result = &mut server => result?,
                () = wait_for_stop(requested) => {
                    // 等待管理端送出停机响应，对其他未完成的请求设置排空上限。
                    if let Ok(result) = tokio::time::timeout(Duration::from_secs(3), server).await {
                        result?;
                    }
                }
            }
        } else {
            std::future::pending::<()>().await;
        }
        Ok(())
    };
    tokio::select! {
        result = service_with_reload(control, identity, allowed, relay, Some(online)) => result,
        result = Plugins::serve(plugins) => result,
        result = virtual_networks => result,
        result = serve => result,
        result = tokio::signal::ctrl_c() => Ok(result?),
    }
}

async fn wait_for_stop(mut requested: watch::Receiver<bool>) {
    let _ = requested.wait_for(|stop| *stop).await;
}
