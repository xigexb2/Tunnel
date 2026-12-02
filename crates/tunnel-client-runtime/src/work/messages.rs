//! 在 TCP 字节流上按两字节大端长度读取消息，UDP 则保持原有数据报边界。

use anyhow::{Result, bail, ensure};
use axum::body::Bytes;
use tunnel_protocol::frame::{Frame, MAX_TCP, MAX_UDP};
use tunnel_transport::{self as wire, In, Out};

#[derive(Clone, Copy)]
pub(super) enum InputKind {
    Tcp,
    Udp,
}

pub(super) struct Messages {
    input: In,
    kind: InputKind,
    buffer: Vec<u8>,
    offset: usize,
}

impl Messages {
    pub(super) fn new(input: In, kind: InputKind) -> Self {
        Self {
            input,
            kind,
            buffer: Vec::new(),
            offset: 0,
        }
    }

    pub(super) async fn next(&mut self) -> Result<Option<Bytes>> {
        loop {
            if matches!(self.kind, InputKind::Tcp) {
                let pending = &self.buffer[self.offset..];
                if let [hi, lo, ..] = pending {
                    let length = usize::from(u16::from_be_bytes([*hi, *lo]));
                    ensure!(length <= MAX_UDP, "跨协议消息超长");
                    if let Some(message) = pending.get(2..length + 2) {
                        self.offset += length + 2;
                        return Ok(Some(Bytes::copy_from_slice(message)));
                    }
                }
                self.buffer.drain(..self.offset);
                self.offset = 0;
            }
            let Some(raw) = wire::read_data(&mut self.input).await? else {
                return self.finish();
            };
            match (self.kind, Frame::decode(&raw)?) {
                (InputKind::Tcp, Frame::Tcp(bytes)) => self.buffer.extend_from_slice(bytes),
                (InputKind::Tcp, Frame::HalfClose) => return self.finish(),
                (InputKind::Udp, Frame::Datagram(bytes)) => {
                    let start = raw.len() - bytes.len();
                    return Ok(Some(raw.slice(start..)));
                }
                _ => bail!("跨协议映射收到了不匹配的数据帧"),
            }
        }
    }

    fn finish(&self) -> Result<Option<Bytes>> {
        ensure!(
            self.buffer.len() == self.offset,
            "跨协议消息在完整接收前已断开"
        );
        Ok(None)
    }
}

pub(super) async fn send(out: &mut Out, kind: InputKind, message: &[u8]) -> Result<()> {
    ensure!(message.len() <= MAX_UDP, "跨协议响应超长");
    match kind {
        InputKind::Tcp => {
            let prefix = (message.len() as u16).to_be_bytes();
            let mut frame = Vec::with_capacity(message.len() + prefix.len());
            frame.extend_from_slice(&prefix);
            frame.extend_from_slice(message);
            for chunk in frame.chunks(MAX_TCP) {
                wire::write_data(out, Frame::Tcp(chunk).encode()).await?;
            }
        }
        InputKind::Udp => wire::write_data(out, Frame::Datagram(message).encode()).await?,
    }
    Ok(())
}

pub(super) async fn finish(out: &mut Out, kind: InputKind) -> Result<()> {
    if matches!(kind, InputKind::Tcp) {
        wire::write_data(out, Frame::HalfClose.encode()).await?;
    }
    Ok(())
}
