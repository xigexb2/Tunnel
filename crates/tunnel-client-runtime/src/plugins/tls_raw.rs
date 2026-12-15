//! 本地主机 TLS 入口将解密后的字节流转发到固定 TCP 上游

use super::listener_tls;
use anyhow::{Context, Result, ensure};
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    time::Duration,
};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tunnel_transport as wire;

use super::valid_listener;

const MAX_CONNECTIONS: usize = 128;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// 预先验证服务端证书及固定上游，运行时不解析或切换目标
pub struct TlsRaw {
    upstream: SocketAddr,
    tls: listener_tls::ListenerTls,
}

impl TlsRaw {
    pub fn prepare(upstream: SocketAddr, certificate_file: &Path, key_file: &Path) -> Result<Self> {
        if let SocketAddr::V6(address) = upstream {
            ensure!(address.scope_id() == 0, "上游 IPv6 地址不能包含区域编号");
        }
        let ip = upstream.ip().to_canonical();
        let internal = match ip {
            IpAddr::V4(ip) => ip.is_private() || ip.is_loopback(),
            IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback(),
        };
        ensure!(
            internal && upstream.port() != 0,
            "TLS 转发上游必须为指定非零端口的私网或回环 IP 地址"
        );
        Ok(Self {
            upstream: SocketAddr::new(ip, upstream.port()),
            tls: listener_tls::prepare(certificate_file, key_file, &[])?,
        })
    }

    pub async fn serve(self, listener: TcpListener) -> Result<()> {
        let local = listener.local_addr()?;
        ensure!(
            valid_listener(local),
            "TLS 转发插件监听必须使用非零端口和本机可绑定的单播或通配地址"
        );
        ensure!(local != self.upstream, "TLS 转发插件不能把自身作为上游");
        // 监听结束时连接任务一并取消。握手、拨号和转发共用并发上限。
        let mut connections = JoinSet::new();
        let tls = self.tls.start();
        loop {
            tokio::select! {
                completed = connections.join_next(), if !connections.is_empty() => {
                    if let Some(Err(error)) = completed {
                        tracing::error!(%error, "TLS 转发连接任务异常退出");
                    }
                }
                accepted = wire::accept_tcp(&listener), if connections.len() < MAX_CONNECTIONS => {
                    let (socket, _) = accepted?;
                    let Some(acceptor) = tls.acceptor() else { continue };
                    let upstream = self.upstream;
                    connections.spawn(async move {
                        if let Err(error) = forward(socket, acceptor, upstream).await {
                            tracing::debug!(%error, "TLS 转发连接已关闭");
                        }
                    });
                }
            }
        }
    }
}

async fn forward(socket: TcpStream, tls: TlsAcceptor, upstream: SocketAddr) -> Result<()> {
    wire::tune_tcp(&socket);
    let mut downstream = timeout(HANDSHAKE_TIMEOUT, tls.accept(socket))
        .await
        .context("等待 TLS 握手超时")?
        .context("建立 TLS 会话")?;
    // 握手成功后才拨号，确保无效连接无法触达本地服务。
    let mut upstream = timeout(DIAL_TIMEOUT, TcpStream::connect(upstream))
        .await
        .context("等待固定 TCP 上游超时")?
        .context("连接固定 TCP 上游")?;
    wire::tune_tcp(&upstream);
    // 分别传播两个方向的关闭，保留一侧 EOF 后另一侧继续发送的语义。
    copy_bidirectional(&mut downstream, &mut upstream)
        .await
        .context("转发 TLS 明文字节流")?;
    Ok(())
}
