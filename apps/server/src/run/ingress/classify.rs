//! 窥读控制端口的协议前言，将完整套接字交给对应的握手处理器。
//!
//! author: xigexb
//! data: 2026-12-12T13:32:43+08:00
//! since: 0.0.2

use anyhow::{Context, Result, bail, ensure};
use rustls::{SignatureScheme, server::Acceptor};
use std::time::Duration;
use tokio::{
    net::TcpStream,
    time::{sleep, timeout},
};
use tunnel_gateway::neutrino::{
    DEFAULT_MAX_FRAME_LENGTH, TYPE_AUTH, TYPE_CONNECT, TYPE_UDP_CONNECT,
};

const CLASSIFY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HELLO: usize = 64 * 1024;
const FRP_WS: &[u8] = b"GET /~!frp ";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Protocol {
    Native,
    Frp,
    NeutrinoTls,
    NeutrinoPlain,
}

/// 只选择协议处理器；身份和证书始终交由选中的处理器验证。
pub(super) async fn classify(socket: &TcpStream) -> Result<Protocol> {
    timeout(CLASSIFY_TIMEOUT, classify_start(socket))
        .await
        .context("识别共享控制端口协议超时")?
}

async fn classify_start(socket: &TcpStream) -> Result<Protocol> {
    let mut prefix = [0; 1];
    peek_at_least(socket, &mut prefix, 1).await?;
    match prefix[0] {
        // 官方 frpc TCP 使用 disableCustomTLSFirstByte=false 写出此标记。
        0x17 => Ok(Protocol::Frp),
        0x16 => classify_tls(socket).await,
        b'G' => {
            let mut request = [0; FRP_WS.len()];
            peek_at_least(socket, &mut request, FRP_WS.len()).await?;
            if request.as_slice() == FRP_WS {
                Ok(Protocol::Frp)
            } else {
                // 原生控制器负责校验 WebSocket Upgrade 及完整路径。
                Ok(Protocol::Native)
            }
        }
        0 => {
            // 允许的中微子帧长最多 2 MiB，四字节网络序长度的最高字节必为零。
            let mut header = [0; 5];
            peek_at_least(socket, &mut header, 5).await?;
            let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
            ensure!(
                (13..=DEFAULT_MAX_FRAME_LENGTH - 4).contains(&length)
                    && matches!(header[4], TYPE_AUTH | TYPE_CONNECT | TYPE_UDP_CONNECT),
                "中微子明文首帧无效"
            );
            Ok(Protocol::NeutrinoPlain)
        }
        _ => bail!("共享控制端口协议前言无效"),
    }
}

/// 交给 rustls 验证和重组各条 TLS 记录，再检查原生控制 ALPN 或 PQC 签名。
async fn classify_tls(socket: &TcpStream) -> Result<Protocol> {
    let mut parser = Acceptor::default();
    let mut bytes = vec![0; 4096];
    let mut parsed = 0;
    loop {
        let count = peek_at_least(socket, &mut bytes, parsed + 1).await?;
        let mut fresh = &bytes[parsed..count];
        while !fresh.is_empty() {
            ensure!(parser.read_tls(&mut fresh)? != 0, "无法读取 TLS 握手记录");
            if let Some(accepted) = parser.accept().map_err(|(error, _)| error)? {
                let hello = accepted.client_hello();
                // 原生 HTTP/WSS 控制连接也使用仅包含 ML-DSA-87 的签名方案。
                let native = hello.signature_schemes() == [SignatureScheme::ML_DSA_87]
                    || hello.alpn().is_some_and(|mut names| {
                        names.any(|name| name.starts_with(b"xigexb-control/msgpack/"))
                    });
                return Ok(if native {
                    Protocol::Native
                } else {
                    Protocol::NeutrinoTls
                });
            }
        }
        parsed = count;
        if parsed == bytes.len() {
            ensure!(parsed < MAX_HELLO, "TLS 握手超过共享端口识别上限");
            bytes.resize((parsed * 2).min(MAX_HELLO), 0);
        }
    }
}

/// 已窥读的字节仍留在接收队列；遇到分片时退避等待，避免重复可读通知导致空转。
async fn peek_at_least(socket: &TcpStream, bytes: &mut [u8], minimum: usize) -> Result<usize> {
    let mut delay = Duration::from_millis(1);
    loop {
        let count = socket.peek(bytes).await?;
        ensure!(count != 0, "客户端在协议识别前关闭连接");
        if count >= minimum {
            return Ok(count);
        }
        sleep(delay).await;
        delay = (delay * 2).min(Duration::from_millis(32));
    }
}
