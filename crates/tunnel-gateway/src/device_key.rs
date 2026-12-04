//! 设备证书申请的准入和签发限额。

use anyhow::{Context, Result, ensure};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use tunnel_protocol::device_key::{MAX_CSR_BYTES, Request, Response, valid_client_key};
use tunnel_session::State;
use tunnel_storage::device_rotation::InitialCandidateExpired;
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
    pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

    pub fn new(token: TransportTokenGate) -> Self {
        Self {
            limits: Arc::new(Limits::default()),
            token,
        }
    }

    pub fn acquire(&self) -> Result<OwnedSemaphorePermit> {
        self.limits
            .connections
            .clone()
            .try_acquire_owned()
            .context("客户端签发连接已达上限")
    }

    pub async fn respond(&self, state: &State, request: Request) -> Response {
        let include_tunnel_ca = request.include_tunnel_ca && request.refresh_only;
        match issue(state, &self.limits.signatures, request).await {
            Ok(cert) => Response::Issued {
                chain: cert.chain,
                expires_at: cert.expires,
                transport_token: self.token.active_for_device_key(),
                tunnel_ca: include_tunnel_ca.then(|| state.issuer.certificate_pem().to_owned()),
            },
            Err(error) if error.is::<InitialCandidateExpired>() => {
                Response::InitialCandidateExpired
            }
            Err(_) => Response::Rejected,
        }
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
    state: &State,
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
    timeout(
        SIGN_TIMEOUT,
        state.db.issue_device_key(
            &state.issuer,
            &request.device_key,
            request.csr,
            request.refresh_only,
            signature,
        ),
    )
    .await?
}
