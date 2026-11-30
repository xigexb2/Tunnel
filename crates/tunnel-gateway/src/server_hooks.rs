//! 设备控制登录的同步 HTTP 准入决策

use anyhow::{Result, ensure};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, StatusCode,
    body::Bytes,
    header::{ACCEPT, CONNECTION, CONTENT_TYPE, HOST},
};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};
use tunnel_protocol::Response;
use tunnel_session::{DeviceUse, State};
use tunnel_storage::Device;
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

const LOGIN_PATH: &str = "/api/v1/hooks/device-login";
const MAX_HOOKS: usize = 4;
const MAX_RESPONSE_BYTES: usize = 1024;
const MAX_HEADER_BYTES: usize = 8192;

/// 由服务端启动配置确定的登录决策链
#[derive(Clone, Default)]
pub struct ServerHooks {
    device_login: Option<Arc<LoginHooks>>,
}

struct LoginHooks {
    endpoints: Vec<SocketAddr>,
    deadline: Duration,
    slots: Semaphore,
}

#[derive(Serialize)]
struct LoginEvent<'a> {
    version: u8,
    event: &'static str,
    request_id: Uuid,
    device_id: &'a str,
    owner: &'a str,
    role: &'a str,
    source: SocketAddr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginDecision {
    decision: Decision,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Decision {
    Allow,
    Deny,
}

#[derive(Clone, Copy)]
enum LoginFailure {
    Busy,
    Timeout,
    Unavailable,
    InvalidResponse,
    Denied,
}

impl LoginFailure {
    fn reason(self) -> &'static str {
        match self {
            Self::Busy => "hook_busy",
            Self::Timeout => "hook_timeout",
            Self::Unavailable => "hook_unavailable",
            Self::InvalidResponse => "hook_invalid_response",
            Self::Denied => "hook_denied",
        }
    }
}

impl ServerHooks {
    /// 回环地址按声明顺序执行，超时与并发额度作用于整条决策链
    pub fn device_login(
        endpoints: Vec<SocketAddr>,
        deadline: Duration,
        max_inflight: usize,
    ) -> Result<Self> {
        ensure!(
            endpoints.len() <= MAX_HOOKS,
            "登录钩子最多配置 {MAX_HOOKS} 个"
        );
        ensure!(
            (Duration::from_millis(25)..=Duration::from_secs(5)).contains(&deadline),
            "登录钩子超时必须在 25 到 5000 毫秒之间"
        );
        ensure!(
            (1..=256).contains(&max_inflight),
            "登录钩子并发额度必须在 1 到 256 之间"
        );
        let mut seen = HashSet::with_capacity(endpoints.len());
        for address in &endpoints {
            ensure!(
                address.ip().is_loopback() && address.port() != 0,
                "登录钩子必须使用固定回环地址和非零端口"
            );
            ensure!(seen.insert(address), "登录钩子地址不能重复");
        }
        Ok(Self {
            device_login: (!endpoints.is_empty()).then(|| {
                Arc::new(LoginHooks {
                    endpoints,
                    deadline,
                    slots: Semaphore::new(max_inflight),
                })
            }),
        })
    }

    async fn admit_device(
        &self,
        device_id: &str,
        owner: &str,
        role: &str,
        source: SocketAddr,
    ) -> Result<(), LoginFailure> {
        let Some(hooks) = &self.device_login else {
            return Ok(());
        };
        // 不排队，避免扩展端故障时积累未登录会话或额外连接
        let _slot = hooks.slots.try_acquire().map_err(|_| LoginFailure::Busy)?;
        let event = LoginEvent {
            version: 1,
            event: "device_login",
            request_id: Uuid::new_v4(),
            device_id,
            owner,
            role,
            source,
        };
        let body = serde_json::to_vec(&event).map_err(|_| LoginFailure::Unavailable)?;
        let body = Bytes::from(body);
        timeout(hooks.deadline, async {
            for &endpoint in &hooks.endpoints {
                let result = exchange(endpoint, body.clone()).await;
                if let Err(reason) = result {
                    tracing::debug!(
                        request_id = %event.request_id,
                        %endpoint,
                        reason = reason.reason(),
                        "设备登录钩子未放行"
                    );
                    return Err(reason);
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| LoginFailure::Timeout)?
    }
}

/// 等待准入决策期间继续读控制消息，使断开或吊销能立即取消外部请求
pub(crate) async fn confirm_login(
    hooks: &ServerHooks,
    state: &State,
    socket: &mut Socket,
    device: &Device,
    owner: &str,
    device_use: &DeviceUse,
    source: SocketAddr,
) -> Result<bool> {
    if hooks.device_login.is_none() {
        return Ok(true);
    }
    let decision = hooks.admit_device(&device.id, owner, &device.role, source);
    tokio::pin!(decision);
    loop {
        tokio::select! {
            _ = device_use.cancelled() => return Ok(false),
            connected = wire::control_peer(socket) => {
                if !connected? {
                    return Ok(false);
                }
            }
            result = &mut decision => {
                let Err(failure) = result else { return Ok(true); };
                state.history.operation(owner, &device.id, "device_login_hook", failure.reason());
                wire::send(socket, &Response::Error {
                    message: "设备控制连接未通过准入策略".into(),
                }).await?;
                return Ok(false);
            }
        }
    }
}

async fn exchange(endpoint: SocketAddr, payload: Bytes) -> Result<(), LoginFailure> {
    let stream = TcpStream::connect(endpoint)
        .await
        .map_err(|_| LoginFailure::Unavailable)?;
    let request = Request::post(LOGIN_PATH)
        .header(HOST, endpoint.to_string())
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json")
        .header(CONNECTION, "close")
        .body(Full::new(payload))
        .map_err(|_| LoginFailure::Unavailable)?;
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(MAX_HEADER_BYTES)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| LoginFailure::Unavailable)?;
    let response = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| LoginFailure::InvalidResponse)?;
        if response.status() != StatusCode::OK {
            return Err(LoginFailure::InvalidResponse);
        }
        let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|_| LoginFailure::InvalidResponse)?
            .to_bytes();
        let result: LoginDecision =
            serde_json::from_slice(&body).map_err(|_| LoginFailure::InvalidResponse)?;
        match result.decision {
            Decision::Allow => Ok(()),
            Decision::Deny => Err(LoginFailure::Denied),
        }
    };
    tokio::pin!(response);
    // 在当前任务驱动上下游，超时或客户端断开时同时关闭 HTTP 套接字
    tokio::select! {
        result = &mut response => result,
        result = connection => {
            result.map_err(|_| LoginFailure::InvalidResponse)?;
            response.await
        }
    }
}
