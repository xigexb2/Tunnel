//! 设备日志上报只在已协商能力的控制会话内读写。

use anyhow::{Result, ensure};
use tunnel_protocol::{Response, device_logs::Record};
use tunnel_session::{State, history::now_ms};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

pub(super) async fn handle(
    state: &State,
    socket: &mut Socket,
    device: &str,
    generation: Uuid,
    batch_id: Uuid,
    records: &[Record],
    dropped: u32,
) -> Result<()> {
    {
        let controls = state.controls.lock().await;
        ensure!(
            controls
                .get(device)
                .is_some_and(|control| control.generation == generation),
            "设备日志控制会话已被接管"
        );
    }
    state
        .db
        .append_device_logs(device, batch_id, records, dropped, now_ms())
        .await?;
    wire::send(socket, &Response::DeviceLogAck { batch_id }).await
}
