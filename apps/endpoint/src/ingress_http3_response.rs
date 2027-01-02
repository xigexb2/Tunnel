//! 由 Hyper 解码上游响应边界，按 HTTP/3 发送窗口逐帧交付。

use anyhow::Result;
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{Response, Version};
use std::time::Duration;
use tokio::time::timeout;

use super::Payload;

type Output = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
const IO_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) async fn write(stream: &mut Output, response: Response<Payload>) -> Result<()> {
    let (mut parts, mut body) = response.into_parts();
    parts.version = Version::HTTP_3;
    timeout(
        IO_TIMEOUT,
        stream.send_response(Response::from_parts(parts, ())),
    )
    .await??;
    // 上游驱动随响应体一起释放，无须对长连接等待套接字 EOF。
    while let Some(frame) = timeout(IO_TIMEOUT, body.frame()).await? {
        if let Ok(data) = frame?.into_data() {
            timeout(IO_TIMEOUT, stream.send_data(data)).await??;
        }
    }
    timeout(IO_TIMEOUT, stream.finish()).await??;
    Ok(())
}
