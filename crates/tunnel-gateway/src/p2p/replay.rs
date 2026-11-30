//! 复用设备控制入口，以当前访问端身份核对末次样本的补报授权。

use anyhow::{Result, ensure};
use tokio::time::timeout;
use tunnel_protocol::{Response, p2p::TRAFFIC_MAX_BYTES};
use tunnel_session::{State, history::now_ms};
use tunnel_storage::Device;
use tunnel_transport::Socket;
use uuid::Uuid;

use super::signal::{SIGNAL_TIMEOUT, send};

pub(crate) const RETENTION_SECS: i64 = 7 * 86_400;

pub(crate) async fn submit(
    (state, mut socket, visitor, expires): (&State, Socket, Device, i64),
    (access_id, sampled_at_ms, up, down): (Uuid, i64, u64, u64),
) -> Result<()> {
    ensure!(
        visitor.role == "visitor" && expires > tunnel_pki::now(),
        "只有持有效证书的访问设备可补报直连流量"
    );
    ensure!(
        sampled_at_ms > 0 && up <= TRAFFIC_MAX_BYTES && down <= TRAFFIC_MAX_BYTES,
        "待补报的直连流量样本无效"
    );
    let accepted = timeout(
        SIGNAL_TIMEOUT,
        state.db.replay_direct_traffic(
            &visitor.id,
            access_id,
            sampled_at_ms,
            now_ms(),
            (up as i64, down as i64),
        ),
    )
    .await??;
    let response = if accepted {
        Response::P2pTrafficRecorded
    } else {
        Response::P2pTrafficReplayExpired
    };
    send(&mut socket, &response).await
}
