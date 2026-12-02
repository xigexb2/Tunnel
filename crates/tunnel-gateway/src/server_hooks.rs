//! 服务端控制、连接和映射事件的 HTTP 扩展决策

mod changes;
mod closing;
mod exchange;
mod oidc;
mod routes;

pub(crate) use changes::{HEADER_PREFIX, HookHeaders};
pub use closing::CloseMapping;
pub use routes::HookRoute;

use anyhow::{Result, ensure};
use changes::Rewrite;
use exchange::exchange;
use hyper::body::Bytes;
use serde::Serialize;
use std::{collections::HashSet, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{sync::Semaphore, time::timeout};
use tunnel_protocol::Response;
use tunnel_session::{DeviceUse, State};
use tunnel_storage::Client;
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

const MAX_HOOKS: usize = 4;

/// 由服务端启动参数确定的独立决策链
#[derive(Clone, Default)]
pub struct ServerHooks {
    device_login: HookChain,
    heartbeat: HookChain,
    work_connection: HookChain,
    oidc: Option<Arc<oidc::Verifier>>,
    routes: routes::RouteHooks,
}

/// 单类事件的固定回环端点、总时限及并发额度
#[derive(Clone, Default)]
pub struct HookChain(Option<Arc<Chain>>);

struct Chain {
    endpoints: Vec<SocketAddr>,
    deadline: Duration,
    slots: Arc<Semaphore>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    work: Option<WorkHook<'a>>,
}

#[derive(Clone, Copy)]
pub(crate) enum Event<'a> {
    Login,
    Heartbeat,
    Work(WorkHook<'a>),
}

#[derive(Clone, Copy, Serialize)]
pub(crate) struct WorkHook<'a> {
    #[serde(skip)]
    pub(crate) transport: WorkTransport,
    pub(crate) path: &'a str,
    pub(crate) ticket: Uuid,
    pub(crate) control_generation: Uuid,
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

impl Event<'_> {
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
            Self::Work(work) => Some(work.transport),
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
    pub(crate) device: &'a Client,
    pub(crate) owner: &'a str,
    pub(crate) device_use: &'a DeviceUse,
    pub(crate) source: SocketAddr,
}

#[derive(Debug, Clone, Copy)]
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

/// 区分准入拒绝与上游目标故障，入口只向调用者返回通用状态。
#[derive(Debug)]
pub(crate) struct AccessRejection(HookFailure);

impl std::fmt::Display for AccessRejection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("业务连接未通过准入策略")
    }
}

impl std::error::Error for AccessRejection {}

impl AccessRejection {
    pub(crate) const fn rejected() -> Self {
        Self(HookFailure::Denied)
    }
    pub(crate) fn denied(&self) -> bool {
        matches!(self.0, HookFailure::Denied)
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
                slots: Arc::new(Semaphore::new(max_inflight)),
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
            routes: routes::RouteHooks::default(),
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

    fn chain(&self, event: Event<'_>) -> Option<&Chain> {
        match event {
            Event::Login => &self.device_login,
            Event::Heartbeat => &self.heartbeat,
            Event::Work(_) => &self.work_connection,
        }
        .0
        .as_deref()
    }

    pub(crate) fn enabled(&self, event: Event<'_>) -> bool {
        self.chain(event).is_some()
    }

    /// 心跳等待由控制会话驱动，设备的其他合法回执仍按原协议处理。
    pub(crate) async fn heartbeat_allowed(&self, subject: &Subject<'_>) -> bool {
        let event = Event::Heartbeat;
        let Some(chain) = self.chain(event) else {
            return true;
        };
        match chain.decide(event, subject).await {
            Ok(()) => true,
            Err(failure) => {
                subject.state.history.operation(
                    subject.owner,
                    &subject.device.id,
                    event.audit_action(),
                    failure.reason(),
                );
                false
            }
        }
    }

    /// 等待策略时继续读取对端并响应吊销，使外部请求可随会话取消
    pub(crate) async fn confirm(
        &self,
        event: Event<'_>,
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
                biased;
                _ = subject.device_use.cancelled() => return Ok(Admission::PeerClosed),
                result = &mut decision => {
                    let Err(failure) = result else { return Ok(Admission::Allowed); };
                    subject.state.history.operation(subject.owner, &subject.device.id, event.audit_action(), failure.reason());
                    wire::send(socket, &Response::Error { message: event.rejection().into() }).await?;
                    return Ok(Admission::Rejected);
                }
                connected = wire::control_peer(socket) => {
                    if !connected? {
                        return Ok(Admission::PeerClosed);
                    }
                }
            }
        }
    }
}

impl Chain {
    async fn decide(&self, event: Event<'_>, subject: &Subject<'_>) -> Result<(), HookFailure> {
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
            work: if let Event::Work(work) = event {
                Some(work)
            } else {
                None
            },
        };
        let body = serde_json::to_vec(&message).map_err(|_| HookFailure::Unavailable)?;
        let body = Bytes::from(body);
        timeout(self.deadline, async {
            for &endpoint in &self.endpoints {
                let result = exchange(endpoint, event.path(), body.clone(), Rewrite::None).await;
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
