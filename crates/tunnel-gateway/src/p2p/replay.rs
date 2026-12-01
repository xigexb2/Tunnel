//! 通过正式控制入口按设备角色核对并提交已授权的补报。

use anyhow::{Result, bail, ensure};
use tokio::time::timeout;
use tunnel_protocol::{Request, Response, p2p::TRAFFIC_MAX_BYTES};
use tunnel_session::{State, history::now_ms};
use tunnel_storage::Device;
use tunnel_transport::Socket;

use super::signal::{SIGNAL_TIMEOUT, send};

pub(crate) const RETENTION_SECS: i64 = 7 * 86_400;

pub(crate) async fn submit(
    (state, mut socket, device, expires): (&State, Socket, Device, i64),
    request: Request,
) -> Result<()> {
    let (access_id, sampled_at_ms, up, down, sample) = match request {
        Request::P2pTrafficReplay {
            access_id,
            sampled_at_ms,
            bytes_up,
            bytes_down,
            checkpoint,
        } if device.role == "visitor" => (
            access_id,
            sampled_at_ms,
            bytes_up,
            bytes_down,
            Sample::Visitor(!checkpoint),
        ),
        Request::P2pProviderReplay {
            access_id,
            sampled_at_ms,
            bytes_up,
            bytes_down,
            final_sample,
        } if device.role == "provider" => (
            access_id,
            sampled_at_ms,
            bytes_up,
            bytes_down,
            Sample::Provider(final_sample),
        ),
        _ => bail!("当前设备角色不允许提交该直连补报样本"),
    };
    ensure!(
        expires > tunnel_pki::now(),
        "只有持有效证书的设备可补报直连流量"
    );
    ensure!(
        sampled_at_ms > 0 && up <= TRAFFIC_MAX_BYTES && down <= TRAFFIC_MAX_BYTES,
        "待补报的直连流量样本无效"
    );
    let accepted = timeout(SIGNAL_TIMEOUT, async {
        match sample {
            Sample::Provider(final_sample) => {
                state
                    .db
                    .replay_direct_provider_audit(
                        &device.id,
                        access_id,
                        (sampled_at_ms, now_ms()),
                        (up as i64, down as i64, final_sample),
                    )
                    .await
            }
            Sample::Visitor(final_sample) => {
                state
                    .db
                    .replay_direct_traffic(
                        &device.id,
                        access_id,
                        sampled_at_ms,
                        now_ms(),
                        (up as i64, down as i64, final_sample),
                    )
                    .await
            }
        }
    })
    .await??;
    let response = if accepted {
        Response::P2pTrafficRecorded
    } else {
        Response::P2pTrafficReplayExpired
    };
    send(&mut socket, &response).await
}

enum Sample {
    Visitor(bool),
    Provider(bool),
}
