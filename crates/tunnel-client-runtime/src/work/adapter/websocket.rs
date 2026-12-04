//! 将完整业务消息作为二进制 WebSocket 帧转发。

use super::{
    super::messages::{self, InputKind, Messages},
    IO_TIMEOUT, OPEN_TIMEOUT,
    web::Target,
};
use anyhow::{Result, bail};
use futures_util::{SinkExt, StreamExt};
use std::time::Duration;
use tokio::time::{Instant, sleep_until, timeout};
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{Message, client::IntoClientRequest, protocol::WebSocketConfig},
};
use tunnel_protocol::{Response, frame::MAX_UDP};
use tunnel_transport::{self as wire, Socket};

pub(super) async fn forward(
    mut socket: Socket,
    target: Target<'_>,
    kind: InputKind,
    idle: Duration,
) -> Result<()> {
    let limits = WebSocketConfig::default()
        .read_buffer_size(16 * 1024)
        .write_buffer_size(0)
        .max_write_buffer_size(2 * MAX_UDP)
        .max_message_size(Some(MAX_UDP))
        .max_frame_size(Some(MAX_UDP));
    let stream = target.stream().await?;
    let mut request = target.url().into_client_request()?;
    tunnel_protocol::http_headers::apply(request.headers_mut(), target.headers);
    let (mut peer, _) = timeout(
        OPEN_TIMEOUT,
        client_async_with_config(request, stream, Some(limits)),
    )
    .await??;
    wire::send(&mut socket, &Response::Ready).await?;
    let (mut out, input) = wire::split(socket);
    let mut input = Messages::new(input, kind);
    let mut input_closed = false;
    let mut deadline = Instant::now() + idle;
    loop {
        tokio::select! {
            _ = sleep_until(deadline) => break,
            message = input.next(), if !input_closed => match message? {
                Some(payload) => {
                    timeout(IO_TIMEOUT, peer.send(Message::Binary(payload))).await??;
                    deadline = Instant::now() + idle;
                }
                None => {
                    input_closed = true;
                    deadline = Instant::now() + idle;
                }
            },
            message = peer.next() => match message.transpose()? {
                Some(Message::Binary(payload)) => {
                    messages::send(&mut out, kind, &payload).await?;
                    if !input_closed { deadline = Instant::now() + idle; }
                }
                Some(Message::Text(payload)) => {
                    messages::send(&mut out, kind, payload.as_bytes()).await?;
                    if !input_closed { deadline = Instant::now() + idle; }
                }
                Some(Message::Ping(_)) => timeout(IO_TIMEOUT, peer.flush()).await??,
                Some(Message::Pong(_)) => {}
                Some(Message::Close(_)) | None => break,
                Some(Message::Frame(_)) => bail!("目标 WebSocket 返回了意外的数据帧"),
            },
        }
    }
    messages::finish(&mut out, kind).await
}
