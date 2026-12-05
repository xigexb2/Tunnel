//! 在已连接的代理上完成 SOCKS5 协商，成功后交回可用于目标 TLS 握手的流

use super::Target;
use anyhow::{Result, bail, ensure};
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub(super) async fn connect(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    target: Target<'_>,
    username: Option<&str>,
    password: &str,
) -> Result<()> {
    let method = if username.is_some() { 2 } else { 0 };
    stream.write_all(&[5, 1, method]).await?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await?;
    ensure!(reply == [5, method], "SOCKS5 代理不支持配置的认证方式");
    if let Some(username) = username {
        let mut request = Zeroizing::new(Vec::with_capacity(3 + username.len() + password.len()));
        request.extend([1, u8::try_from(username.len())?]);
        request.extend_from_slice(username.as_bytes());
        request.push(u8::try_from(password.len())?);
        request.extend_from_slice(password.as_bytes());
        stream.write_all(&request).await?;
        stream.read_exact(&mut reply).await?;
        ensure!(reply == [1, 0], "SOCKS5 代理认证失败");
    }

    let mut request = Vec::with_capacity(24);
    request.extend([5, 1, 0]);
    let port = match target {
        Target::OfficialHost(host) => {
            request.extend([3, u8::try_from(host.len())?]);
            request.extend_from_slice(host.as_bytes());
            443
        }
        Target::Address(address) => {
            append_ip(&mut request, address);
            address.port()
        }
    };
    request.extend(port.to_be_bytes());
    stream.write_all(&request).await?;

    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await?;
    ensure!(reply[0..3] == [5, 0, 0], "SOCKS5 代理连接失败");
    let length = match reply[3] {
        1 => 4,
        3 => usize::from(stream.read_u8().await?),
        4 => 16,
        _ => bail!("SOCKS5 代理返回了无效地址"),
    };
    ensure!(length != 0, "SOCKS5 代理返回了空地址");
    // 读完代理返回的绑定地址和端口，再交还字节流
    let mut discard = [0; 257];
    stream.read_exact(&mut discard[..length + 2]).await?;
    Ok(())
}

fn append_ip(request: &mut Vec<u8>, address: SocketAddr) {
    match address.ip() {
        IpAddr::V4(ip) => {
            request.push(1);
            request.extend(ip.octets());
        }
        IpAddr::V6(ip) => {
            request.push(4);
            request.extend(ip.octets());
        }
    }
}
