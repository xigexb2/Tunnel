//! 启动本地访问者并以完整快照提交配置重载。

use crate::config::{self, Snapshot, Startup, Visitor};
use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, watch},
    task::JoinHandle,
    time::timeout,
};
use tunnel_client_runtime::{VisitRoute, VisitorListener, service_with_reload};
use tunnel_device_identity::{ActiveIdentity, Config};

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
    bindings: HashMap<ListenerKey, Binding>,
}

struct Supervisor {
    file: PathBuf,
    startup: Startup,
    business: Config,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
    allow: watch::Sender<Arc<HashSet<SocketAddr>>>,
    online: watch::Receiver<bool>,
    reload_gate: Mutex<()>,
    applied: Mutex<Applied>,
}

impl Supervisor {
    async fn apply(&self, candidate: Snapshot) -> Result<u64> {
        ensure!(
            candidate.startup == self.startup,
            "入口、根证书和设备身份变更需要重启客户端"
        );
        let mut current = self.applied.lock().await;
        let same = current.revision != 0
            && current.visitors == candidate.visitors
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
        let mut next = HashMap::new();
        for visitor in candidate.visitors.iter().filter(|visitor| visitor.enabled) {
            let key = listener_key(visitor);
            let binding = if let Some(listener) = reserved.remove(&key) {
                let (route, receiver) = watch::channel(visitor.route.clone());
                let (business, identity, name) = (
                    self.business.clone(),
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
            .map(|visitor| {
                let listening = visitor.enabled
                    && current
                        .bindings
                        .get(&listener_key(visitor))
                        .is_some_and(|binding| !binding.task.is_finished());
                let state = if listening {
                    "listening"
                } else if visitor.enabled {
                    "failed"
                } else {
                    "disabled"
                };
                json!({ "name": visitor.name, "path": visitor.route.path, "listen": visitor.listen,
                "protocol": visitor.protocol, "state": state })
            })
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
    let candidate = config::read(&file).await?;
    let control = Config {
        endpoint: candidate.startup.endpoint.clone(),
        root: tokio::fs::read_to_string(&candidate.startup.root)
            .await
            .context("读取根证书")?,
        directory: candidate.startup.identity.clone(),
    };
    let relay = candidate
        .startup
        .relay_endpoint
        .clone()
        .unwrap_or_else(|| control.endpoint.clone());
    let gateway = candidate
        .startup
        .gateway_endpoint
        .clone()
        .unwrap_or_else(|| control.endpoint.clone());
    let mut business = control.clone();
    business.endpoint = gateway;
    let startup = candidate.startup.clone();
    let (identity, observer) = watch::channel(Arc::new(control.load()?));
    let (allow, allowed) = watch::channel(Arc::new(HashSet::new()));
    let (online, observed_online) = watch::channel(false);
    let supervisor = Arc::new(Supervisor {
        file,
        startup,
        business,
        identity: observer,
        allow,
        online: observed_online,
        reload_gate: Mutex::new(()),
        applied: Mutex::new(Applied {
            revision: 0,
            visitors: Vec::new(),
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
                .with_state(ApiState {
                    supervisor: supervisor.clone(),
                    token_digest,
                });
            Some((listener, router))
        }
        (None, None) => None,
        _ => bail!("本地管理地址与令牌文件需要同时设置"),
    };
    supervisor.apply(candidate).await?;
    let serve = async {
        if let Some((listener, router)) = management {
            tracing::info!(addr = %listener.local_addr()?, "客户端本地管理入口已就绪");
            axum::serve(listener, router).await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok(())
    };
    tokio::select! {
        result = service_with_reload(control, identity, allowed, relay, Some(online)) => result,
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
    let candidate = config::read(&state.supervisor.file)
        .await
        .map_err(bad_config)?;
    let revision = state
        .supervisor
        .apply(candidate)
        .await
        .map_err(bad_config)?;
    Ok(Json(json!({ "revision": revision })))
}

async fn status(State(state): State<ApiState>, headers: HeaderMap) -> Api {
    authenticate(&state, &headers)?;
    Ok(Json(state.supervisor.summary().await))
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

fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token).into()
}

fn validate_admin(address: SocketAddr) -> Result<()> {
    ensure!(
        address.ip().is_loopback() && address.port() != 0,
        "客户端管理入口仅允许非零回环端口"
    );
    Ok(())
}

async fn read_token(path: &Path) -> Result<String> {
    let file = tokio::fs::File::open(path)
        .await
        .context("读取客户端管理令牌")?;
    ensure!(
        file.metadata().await?.is_file(),
        "客户端管理令牌必须存放在普通文件"
    );
    let mut token = String::new();
    file.take(513).read_to_string(&mut token).await?;
    ensure!(token.len() <= 512, "客户端管理令牌文件过长");
    let token = token.trim();
    ensure!(
        token.len() >= 32
            && token.len() <= 128
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "客户端管理令牌需要 32–128 个字母、数字、短横线或下划线"
    );
    Ok(token.to_owned())
}

pub async fn call(
    admin: SocketAddr,
    token_file: &Path,
    method: &str,
    route: &str,
) -> Result<Value> {
    validate_admin(admin)?;
    let token = read_token(token_file).await?;
    let request = format!(
        "{method} {route} HTTP/1.1\r\nHost: {admin}\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    timeout(Duration::from_secs(10), async {
        let mut stream = TcpStream::connect(admin)
            .await
            .context("连接客户端本地管理入口")?;
        stream.write_all(request.as_bytes()).await?;
        let mut data = String::new();
        stream.take(512 * 1024).read_to_string(&mut data).await?;
        let (head, body) = data.split_once("\r\n\r\n").context("客户端管理响应无效")?;
        let status = head.split_whitespace().nth(1).unwrap_or_default();
        let response: Value = serde_json::from_str(body).context("解析客户端管理响应")?;
        if status != "200" {
            bail!(
                "{}",
                response
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("客户端管理请求失败")
            );
        }
        Ok(response)
    })
    .await
    .context("客户端管理请求超时")?
}
