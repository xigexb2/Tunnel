//! 启动本地访问者并以完整快照提交配置重载。

use crate::config::{
    self, Snapshot, Startup, Visitor, VisitorInput,
    plugins::Plugins,
    visitor_store::{self, PendingWrite},
};
use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{Mutex, watch},
    task::JoinHandle,
};
use tunnel_client_runtime::{VisitRoute, VisitorListener, service_with_reload};
use tunnel_device_identity::{ActiveIdentity, Config};

mod local_auth;
mod management_client;
mod visitor_writes;
mod visitors;
use local_auth::{digest, read_token, validate_admin};
pub use management_client::call;

type ListenerKey = (&'static str, SocketAddr);
type Api = Result<Json<Value>, (StatusCode, Json<Value>)>;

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
    bindings: HashMap<ListenerKey, Binding>,
}

struct Supervisor {
    file: PathBuf,
    admin_token_file: Option<PathBuf>,
    startup: Startup,
    _store_lock: Option<std::fs::File>,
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
            "入口、根证书、设备身份、传输口令、本地存储路径或插件变更需要重启客户端"
        );
        let mut current = self.applied.lock().await;
        let same = current.revision != 0
            && current.visitors == candidate.visitors
            && current.store_entries == candidate.store_entries
            && **self.allow.borrow() == candidate.allow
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

#[derive(Clone)]
struct ApiState {
    supervisor: Arc<Supervisor>,
    token_digest: [u8; 32],
    shutdown: watch::Sender<bool>,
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
    let store_lock = if let Some(path) = candidate.startup.visitor_store_file.clone() {
        let lock = visitor_store::claim(&path).await?;
        candidate = config::read_with_admin_token(&file, token_file.as_deref()).await?;
        ensure!(
            candidate.startup.visitor_store_file.as_ref() == Some(&path),
            "启动期间本地访问者存储路径发生变更"
        );
        Some(lock)
    } else {
        None
    };
    let control = Config {
        endpoint: candidate.startup.endpoint.clone(),
        root: tokio::fs::read_to_string(&candidate.startup.root)
            .await
            .context("读取根证书")?,
        directory: candidate.startup.identity.clone(),
        transport_token: candidate.startup.transport_token.clone(),
    };
    let relay = candidate.startup.relay_endpoint.clone();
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
        _store_lock: store_lock,
        business,
        identity: observer,
        allow,
        online: observed_online,
        reload_gate: Mutex::new(()),
        applied: Mutex::new(Applied {
            revision: 0,
            visitors: Vec::new(),
            store_entries: Vec::new(),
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
            let router = Router::new()
                .route("/api/v1/config/reload", post(reload))
                .route("/api/v1/status", get(status))
                .merge(visitor_writes::router())
                .route("/api/v1/stop", post(stop))
                .with_state(ApiState {
                    supervisor: supervisor.clone(),
                    token_digest,
                    shutdown,
                });
            Some((listener, router))
        }
        (None, None) => None,
        _ => bail!("本地管理地址与令牌文件需要同时设置"),
    };
    let plugins = std::mem::take(&mut candidate.plugins).bind().await?;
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
        result = serve => result,
        result = tokio::signal::ctrl_c() => Ok(result?),
    }
}

async fn reload(State(state): State<ApiState>, headers: HeaderMap) -> Api {
    authenticate(&state, &headers)?;
    let _reload = state.supervisor.reload_gate.try_lock().map_err(|_| {
        (
            StatusCode::CONFLICT,
            Json(json!({ "error": "客户端正在重新读取配置，请稍后重试" })),
        )
    })?;
    let candidate = config::read_with_admin_token(
        &state.supervisor.file,
        state.supervisor.admin_token_file.as_deref(),
    )
    .await
    .map_err(bad_config)?;
    let revision = state
        .supervisor
        .apply(candidate, None)
        .await
        .map_err(bad_config)?;
    Ok(Json(json!({ "revision": revision })))
}

async fn status(State(state): State<ApiState>, headers: HeaderMap) -> Api {
    authenticate(&state, &headers)?;
    Ok(Json(state.supervisor.summary().await))
}

async fn stop(State(state): State<ApiState>, headers: HeaderMap) -> Api {
    authenticate(&state, &headers)?;
    state.shutdown.send_replace(true);
    Ok(Json(json!({ "stopping": true })))
}

async fn wait_for_stop(mut requested: watch::Receiver<bool>) {
    let _ = requested.wait_for(|stop| *stop).await;
}

fn bad_config(error: anyhow::Error) -> (StatusCode, Json<Value>) {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": error.to_string() })),
    )
}

fn authenticate(state: &ApiState, headers: &HeaderMap) -> Result<(), (StatusCode, Json<Value>)> {
    let authorized = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|token| bool::from(digest(token).ct_eq(&state.token_digest)));
    if authorized {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "客户端管理令牌无效" })),
        ))
    }
}
