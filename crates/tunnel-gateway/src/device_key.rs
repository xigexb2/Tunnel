//! 设备证书申请的准入和签发限额。

use anyhow::{Context, Result, ensure};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError},
    time::{error::Elapsed, timeout},
};
use tunnel_protocol::device_key::{MAX_CSR_BYTES, Request, Response, valid_client_key};
use tunnel_session::{State, metrics::communication};
use tunnel_storage::device_rotation::{InitialCandidateExpired, is_device_key_unavailable};
use tunnel_transport::TransportTokenGate;

const CONNECTIONS: usize = 64;
const SIGNATURES: usize = 8;
const SIGN_TIMEOUT: Duration = Duration::from_secs(10);

/// Web 领证入口复用设备凭据校验和签发限额。
#[derive(Clone)]
pub struct DeviceEnrollment {
    limits: Arc<Limits>,
    token: TransportTokenGate,
}

impl DeviceEnrollment {
    /// 管理 HTTP/3 入口接收申请体的期限
    pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

    /// 创建签发准入器，其克隆共用接收和签名名额
    pub fn new(token: TransportTokenGate) -> Self {
        Self {
            limits: Arc::new(Limits::default()),
            token,
        }
    }

    /// 申请入口接收名额，满载时立即失败，名额随返回的令牌释放
    pub fn acquire(&self) -> Result<OwnedSemaphorePermit> {
        self.limits
            .connections
            .clone()
            .try_acquire_owned()
            .context("客户端签发连接已达上限")
    }

    /// 签发或刷新设备证书，成功后附带当前通信口令。
    /// 签发容量或存储暂不可用时返回 `None`，由 HTTP 入口通知客户端重试。
    pub async fn respond(&self, state: &Arc<State>, request: Request) -> Option<Response> {
        if request.refresh_only {
            communication::refresh();
        } else {
            communication::enrollment();
        }
        let include_tunnel_ca = request.include_tunnel_ca && request.refresh_only;
        let response = match issue(state, &self.limits.signatures, request).await {
            Ok(cert) => Response::Issued {
                chain: cert.chain,
                expires_at: cert.expires,
                transport_token: self.token.active_for_device_key(),
                tunnel_ca: include_tunnel_ca.then(|| state.issuer.certificate_pem().to_owned()),
            },
            Err(error) if error.is::<InitialCandidateExpired>() => {
                Response::InitialCandidateExpired
            }
            Err(error)
                if error.is::<TryAcquireError>()
                    || error.is::<Elapsed>()
                    || error.is::<tokio::task::JoinError>()
                    || is_device_key_unavailable(&error) =>
            {
                communication::unavailable();
                return None;
            }
            Err(_) => Response::Rejected,
        };
        match &response {
            Response::Issued { .. } => communication::issued(),
            Response::InitialCandidateExpired => communication::expired(),
            Response::Rejected => communication::rejected(),
        }
        Some(response)
    }
}

struct Limits {
    connections: Arc<Semaphore>,
    signatures: Arc<Semaphore>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: Arc::new(Semaphore::new(CONNECTIONS)),
            signatures: Arc::new(Semaphore::new(SIGNATURES)),
        }
    }
}

async fn issue(
    state: &Arc<State>,
    signatures: &Arc<Semaphore>,
    request: Request,
) -> Result<tunnel_storage::Issued> {
    ensure!(valid_client_key(&request.device_key), "客户端 key 无效");
    ensure!(
        !request.csr.is_empty() && request.csr.len() <= MAX_CSR_BYTES,
        "设备证书请求长度无效"
    );
    let signature = signatures
        .clone()
        .try_acquire_owned()
        .context("设备证书签发忙")?;
    // 签名名额约束在途任务。即使 HTTP 请求超时或取消，已提交的身份仍须完成旧会话撤权。
    let state = Arc::clone(state);
    let task = tokio::spawn(async move {
        let (certificate, replaced) = state
            .db
            .issue_device_key(
                &state.issuer,
                &request.device_key,
                request.csr,
                request.refresh_only,
                signature,
                state.mapping_gate.write(),
            )
            .await?;
        if let Some((device, guard)) = replaced {
            let drain = state.stop_device(&device).await;
            // 清理工作连接时也需要映射锁。释放锁后只等待已撤销的那一代会话。
            drop(guard);
            timeout(SIGN_TIMEOUT, drain.wait()).await?;
            communication::retired();
        } else if !request.refresh_only {
            // 并发重试可能已读到另一请求刚提交的候选，等待该请求发出撤权信号。
            drop(state.mapping_gate.read().await);
        }
        Ok(certificate)
    });
    timeout(SIGN_TIMEOUT, task).await??
}
