//! 服务端控制会话和工作连接的同步 HTTP 准入决策

mod oidc;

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

const MAX_HOOKS: usize = 4;
const MAX_RESPONSE_BYTES: usize = 1024;
const MAX_HEADER_BYTES: usize = 8192;

/// 由服务端启动参数确定的独立决策链
#[derive(Clone, Default)]
pub struct ServerHooks {
    device_login: HookChain,
    heartbeat: HookChain,
    work_connection: HookChain,
    oidc: Option<Arc<oidc::Verifier>>,
}

/// 单类事件的固定回环端点、总时限及并发额度
#[derive(Clone, Default)]
pub struct HookChain(Option<Arc<Chain>>);

struct Chain {
    endpoints: Vec<SocketAddr>,
    deadline: Duration,
    slots: Semaphore,
}

#[derive(Serialize)]
struct Payload<'a> {
    version: u8,
    event: &'static str,
    request_id: Uuid,
    device_id: &'a str,
    owner: &'a str,
    role: &'a str,
    source: SocketAddr,
    #[serde(skip_serializing_if = "Option::is_none")]
    transport: Option<WorkTransport>,
}

#[derive(Clone, Copy)]
pub(crate) enum Event {
    Login,
    Heartbeat,
    Work(WorkTransport),
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum WorkTransport {
    Wss,
    Quic,
    Kcp,
    #[serde(rename = "tcp_tls")]
    TcpTls,
    #[serde(rename = "ws_tls")]
    WsTls,
}

impl Event {
    fn path(self) -> &'static str {
        match self {
            Self::Login => "/api/v1/hooks/device-login",
            Self::Heartbeat => "/api/v1/hooks/control-heartbeat",
            Self::Work(_) => "/api/v1/hooks/work-connection",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Login => "device_login",
            Self::Heartbeat => "control_heartbeat",
            Self::Work(_) => "work_connection",
        }
    }

    fn audit_action(self) -> &'static str {
        match self {
            Self::Login => "device_login_hook",
            Self::Heartbeat => "heartbeat_hook",
            Self::Work(_) => "work_connection_hook",
        }
    }

    fn rejection(self) -> &'static str {
        match self {
            Self::Login => "设备控制连接未通过准入策略",
            Self::Heartbeat => "设备心跳未通过准入策略",
            Self::Work(_) => "工作连接未通过准入策略",
        }
    }

    fn transport(self) -> Option<WorkTransport> {
        match self {
            Self::Work(transport) => Some(transport),
            _ => None,
        }
    }
}

/// 插件等待结束后的授权结果
pub(crate) enum Admission {
    Allowed,
    Rejected,
    PeerClosed,
}

pub(crate) struct Subject<'a> {
    pub(crate) state: &'a State,
    pub(crate) device: &'a Device,
    pub(crate) owner: &'a str,
    pub(crate) device_use: &'a DeviceUse,
    pub(crate) source: SocketAddr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HookDecision {
    decision: Decision,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Decision {
    Allow,
    Deny,
}

#[derive(Clone, Copy)]
enum HookFailure {
    Busy,
    Timeout,
    Unavailable,
    InvalidResponse,
    Denied,
}

impl HookFailure {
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

impl HookChain {
    /// 回环地址按声明顺序执行，超时与并发额度作用于整条决策链
    pub fn new(
        endpoints: Vec<SocketAddr>,
        deadline: Duration,
        max_inflight: usize,
    ) -> Result<Self> {
        ensure!(
            endpoints.len() <= MAX_HOOKS,
            "每种钩子最多配置 {MAX_HOOKS} 个端点"
        );
        ensure!(
            (Duration::from_millis(25)..=Duration::from_secs(5)).contains(&deadline),
            "钩子超时必须在 25 到 5000 毫秒之间"
        );
        ensure!(
            (1..=256).contains(&max_inflight),
            "钩子并发额度必须在 1 到 256 之间"
        );
        let mut seen = HashSet::with_capacity(endpoints.len());
        for address in &endpoints {
            ensure!(
                address.ip().is_loopback() && address.port() != 0,
                "钩子必须使用固定回环地址和非零端口"
            );
            ensure!(seen.insert(address), "同一事件的钩子地址不能重复");
        }
        Ok(Self((!endpoints.is_empty()).then(|| {
            Arc::new(Chain {
                endpoints,
                deadline,
                slots: Semaphore::new(max_inflight),
            })
        })))
    }
}

impl ServerHooks {
    /// 安装登录、心跳和工作连接各自的决策链
    pub fn new(device_login: HookChain, heartbeat: HookChain, work_connection: HookChain) -> Self {
        Self {
            device_login,
            heartbeat,
            work_connection,
            oidc: None,
        }
    }

    /// 载入由设备身份和发行方共同约束的 OIDC 验证策略
    pub fn with_oidc_file(mut self, file: Option<&std::path::Path>) -> Result<Self> {
        self.oidc = file.map(oidc::Verifier::load).transpose()?.map(Arc::new);
        Ok(self)
    }

    pub(crate) fn oidc_expires(&self, token: Option<&str>, device: &str) -> Result<Option<i64>> {
        self.oidc
            .as_ref()
            .map(|verifier| verifier.verify(token, device))
            .transpose()
    }

    /// 仅安装设备登录决策链
    pub fn device_login(
        endpoints: Vec<SocketAddr>,
        deadline: Duration,
        max_inflight: usize,
    ) -> Result<Self> {
        Ok(Self::new(
            HookChain::new(endpoints, deadline, max_inflight)?,
            HookChain::default(),
            HookChain::default(),
        ))
    }

    fn chain(&self, event: Event) -> Option<&Chain> {
        match event {
            Event::Login => &self.device_login,
            Event::Heartbeat => &self.heartbeat,
            Event::Work(_) => &self.work_connection,
        }
        .0
        .as_deref()
    }

    pub(crate) fn enabled(&self, event: Event) -> bool {
        self.chain(event).is_some()
    }

    /// 等待策略时继续读取对端并响应吊销，使外部请求可随会话取消
    pub(crate) async fn confirm(
        &self,
        event: Event,
        socket: &mut Socket,
        subject: &Subject<'_>,
    ) -> Result<Admission> {
        let Some(chain) = self.chain(event) else {
            return Ok(Admission::Allowed);
        };
        let decision = chain.decide(event, subject);
        tokio::pin!(decision);
        loop {
            tokio::select! {
                _ = subject.device_use.cancelled() => return Ok(Admission::PeerClosed),
                connected = wire::control_peer(socket) => {
                    if !connected? {
                        return Ok(Admission::PeerClosed);
                    }
                }
                result = &mut decision => {
                    let Err(failure) = result else { return Ok(Admission::Allowed); };
                    subject.state.history.operation(subject.owner, &subject.device.id, event.audit_action(), failure.reason());
                    wire::send(socket, &Response::Error { message: event.rejection().into() }).await?;
                    return Ok(Admission::Rejected);
                }
            }
        }
    }
}

impl Chain {
    async fn decide(&self, event: Event, subject: &Subject<'_>) -> Result<(), HookFailure> {
        // 不排队，避免扩展端故障时积累未登录会话或额外连接
        let _slot = self.slots.try_acquire().map_err(|_| HookFailure::Busy)?;
        let message = Payload {
            version: 1,
            event: event.name(),
            request_id: Uuid::new_v4(),
            device_id: &subject.device.id,
            owner: subject.owner,
            role: &subject.device.role,
            source: subject.source,
            transport: event.transport(),
        };
        let body = serde_json::to_vec(&message).map_err(|_| HookFailure::Unavailable)?;
        let body = Bytes::from(body);
        timeout(self.deadline, async {
            for &endpoint in &self.endpoints {
                let result = exchange(endpoint, event.path(), body.clone()).await;
                if let Err(reason) = result {
                    tracing::debug!(
                        request_id = %message.request_id,
                        event = event.name(),
                        %endpoint,
                        reason = reason.reason(),
                        "服务端钩子未放行"
                    );
                    return Err(reason);
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| HookFailure::Timeout)?
    }
}

async fn exchange(
    endpoint: SocketAddr,
    path: &'static str,
    payload: Bytes,
) -> Result<(), HookFailure> {
    let stream = TcpStream::connect(endpoint)
        .await
        .map_err(|_| HookFailure::Unavailable)?;
    let request = Request::post(path)
        .header(HOST, endpoint.to_string())
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json")
        .header(CONNECTION, "close")
        .body(Full::new(payload))
        .map_err(|_| HookFailure::Unavailable)?;
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(MAX_HEADER_BYTES)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| HookFailure::Unavailable)?;
    let response = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| HookFailure::InvalidResponse)?;
        if response.status() != StatusCode::OK {
            return Err(HookFailure::InvalidResponse);
        }
        let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|_| HookFailure::InvalidResponse)?
            .to_bytes();
        let result: HookDecision =
            serde_json::from_slice(&body).map_err(|_| HookFailure::InvalidResponse)?;
        match result.decision {
            Decision::Allow => Ok(()),
            Decision::Deny => Err(HookFailure::Denied),
        }
    };
    tokio::pin!(response);
    // 在当前任务驱动上下游，超时或客户端断开时同时关闭 HTTP 套接字
    tokio::select! {
        result = &mut response => result,
        result = connection => {
            result.map_err(|_| HookFailure::InvalidResponse)?;
            response.await
        }
    }
}
