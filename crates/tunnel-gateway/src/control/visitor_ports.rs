//! 在已认证控制流上交换短期监听预留请求。

use super::{device_extensions::RuntimeControl, liveness::Liveness};
use anyhow::{Context, Result, bail};
use std::time::Duration;
use tunnel_protocol::{Request, Response};
use tunnel_session::{State, VisitorPortExchange};
use tunnel_transport::{self as wire, Socket};

pub(super) async fn exchange(
    state: &State,
    socket: &mut Socket,
    liveness: &Liveness,
    exchange: VisitorPortExchange,
    mut runtime: Option<&mut RuntimeControl<'_>>,
) -> Result<()> {
    if exchange.reply.is_closed() {
        return Ok(());
    }
    let id = exchange.reservation.id;
    wire::send(
        socket,
        &Response::ReserveVisitorListener {
            reservation: exchange.reservation,
        },
    )
    .await?;
    let received = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let request = liveness
                .read(socket)
                .await?
                .context("访问端控制连接已关闭")?;
            if let Some(runtime) = runtime.as_deref_mut()
                && runtime.handle_request(state, socket, &request).await?
            {
                continue;
            }
            match request {
                Request::VisitorListenerReserved {
                    id: received_id,
                    status,
                } if received_id == id => return Ok(status),
                Request::VisitorListenerReserved { .. }
                | Request::VisitorConfigApplied { .. }
                | Request::ConfigSnapshot { .. } => {}
                _ => bail!("访问端监听预留回执格式无效"),
            }
        }
    })
    .await;
    if let Ok(status) = received {
        let _ = exchange.reply.send(status?);
    }
    Ok(())
}
