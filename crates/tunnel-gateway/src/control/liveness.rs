//! 只接受来自已认证且协商支持的控制连接的主动心跳。

use anyhow::{Context, Result, ensure};
use std::sync::Arc;
use tokio::time::{Instant, timeout_at};
use tunnel_protocol::Request;
use tunnel_session::ControlHeartbeat;
use tunnel_transport::{self as wire, Socket};

pub(super) struct Liveness(Option<Arc<ControlHeartbeat>>);

impl Liveness {
    pub(super) fn new(heartbeat: Option<Arc<ControlHeartbeat>>) -> Self {
        Self(heartbeat)
    }

    pub(super) fn expired(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|heartbeat| Instant::now() >= heartbeat.read_deadline())
    }

    pub(super) async fn read(&self, socket: &mut Socket) -> Result<Option<Request>> {
        loop {
            let incoming = wire::control_value(socket);
            let request = if let Some(heartbeat) = &self.0 {
                timeout_at(heartbeat.read_deadline(), incoming)
                    .await
                    .context("设备主动控制心跳超时")??
            } else {
                incoming.await?
            };
            match request {
                Some(Request::ControlHeartbeat) => {
                    let heartbeat = self.0.as_ref().context("设备未协商主动控制心跳")?;
                    ensure!(heartbeat.receive(), "设备主动控制心跳超时");
                    tunnel_session::metrics::communication::heartbeat();
                }
                request => return Ok(request),
            }
        }
    }
}
