//! SOCKS5 主机监听，经过用户名和密码认证后接入固定目标

mod credentials;
mod protocol;
mod udp;

use super::proxy_targets::Targets;
use anyhow::{Context, Result, ensure};
use credentials::Credentials;
use protocol::{Reply, Request};
use std::{collections::BTreeMap, io, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tunnel_transport::{accept_tcp, tune_tcp};

use super::valid_listener;

const MAX_CONNECTIONS: usize = 128;
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const REPLY_TIMEOUT: Duration = Duration::from_secs(5);
const BIND_TIMEOUT: Duration = Duration::from_secs(15);

/// 在启动时加载认证摘要和固定目标，运行时仅按请求地址查表
pub struct Socks5 {
    credentials: Credentials,
    targets: Targets,
    allow_bind: bool,
    allow_udp: bool,
}

impl Socks5 {
    /// 校验本地账号、密码文件和目标授权策略
    pub fn prepare(
        username: &str,
        password_file: &Path,
        allowed_targets: &BTreeMap<String, SocketAddr>,
    ) -> Result<Self> {
        Ok(Self {
            credentials: Credentials::prepare(username, password_file)?,
            targets: Targets::prepare(allowed_targets).context("校验 SOCKS5 目标")?,
            allow_bind: false,
            allow_udp: false,
        })
    }

    /// 显式开启 BIND 或 UDP ASSOCIATE，两个命令分别受固定来源或目标表约束。
    pub fn with_commands(mut self, allow_bind: bool, allow_udp: bool) -> Self {
        self.allow_bind = allow_bind;
        self.allow_udp = allow_udp;
        self
    }

    /// 限制活动会话数，监听停止时终止对应的会话任务
    pub async fn serve(self, listener: TcpListener) -> Result<()> {
        let local = listener.local_addr()?;
        ensure!(
            valid_listener(local),
            "SOCKS5 插件监听必须使用非零端口和本机可绑定的单播或通配地址"
        );
        ensure!(
            !self.targets.contains(local),
            "SOCKS5 插件不能把自身作为上游"
        );
        let state = Arc::new(self);
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                completed = connections.join_next(), if !connections.is_empty() => {
                    if let Some(Err(error)) = completed {
                        tracing::error!(%error, "SOCKS5 会话任务异常退出");
                    }
                }
                accepted = accept_tcp(&listener), if connections.len() < MAX_CONNECTIONS => {
                    let (socket, _) = accepted?;
                    let state = Arc::clone(&state);
                    connections.spawn(async move {
                        if let Err(error) = state.serve_connection(socket).await {
                            tracing::debug!(%error, "SOCKS5 会话已关闭");
                        }
                    });
                }
            }
        }
    }

    async fn serve_connection(&self, mut socket: TcpStream) -> Result<()> {
        tune_tcp(&socket);
        let Some(request) = timeout(NEGOTIATION_TIMEOUT, self.negotiate(&mut socket))
            .await
            .context("等待 SOCKS5 认证或请求超时")??
        else {
            return Ok(());
        };
        let mut upstream = match request {
            Request::Connect(key) => match self.targets.get(&key) {
                Some(address) => Self::connect(&mut socket, address).await?,
                None => return reply(&mut socket, Reply::NotAllowed, None).await,
            },
            Request::Bind(key) if self.allow_bind => match self.targets.get(&key) {
                Some(address) if address.ip().is_loopback() => bind(&mut socket, address).await?,
                _ => return reply(&mut socket, Reply::NotAllowed, None).await,
            },
            Request::Associate(address) if self.allow_udp => {
                return udp::serve(&mut socket, address, &self.targets).await;
            }
            _ => return reply(&mut socket, Reply::CommandNotSupported, None).await,
        };
        let Some(upstream) = &mut upstream else {
            return Ok(());
        };
        // 请求解析精确读取每个字段，提前到达的业务数据仍保留在套接字内
        copy_bidirectional(&mut socket, upstream).await?;
        Ok(())
    }

    async fn negotiate(&self, socket: &mut TcpStream) -> io::Result<Option<Request>> {
        if !protocol::authenticate(socket, &self.credentials).await? {
            return Ok(None);
        }
        match protocol::read_request(socket).await? {
            Ok(request) => Ok(Some(request)),
            Err(reply) => {
                protocol::write_reply(socket, reply, None).await?;
                Ok(None)
            }
        }
    }

    async fn connect(socket: &mut TcpStream, address: SocketAddr) -> Result<Option<TcpStream>> {
        // 仅使用预先登记的目标地址，不解析客户端提供的名称
        let (status, bound, upstream) =
            match timeout(DIAL_TIMEOUT, TcpStream::connect(address)).await {
                Ok(Ok(stream)) => {
                    let bound = stream.local_addr()?;
                    tune_tcp(&stream);
                    (Reply::Succeeded, Some(bound), Some(stream))
                }
                Ok(Err(error)) => (Reply::for_connect_error(error.kind()), None, None),
                Err(_) => (Reply::HostUnreachable, None, None),
            };
        reply(socket, status, bound).await?;
        Ok(upstream)
    }
}

async fn reply(socket: &mut TcpStream, status: Reply, bound: Option<SocketAddr>) -> Result<()> {
    timeout(REPLY_TIMEOUT, protocol::write_reply(socket, status, bound))
        .await
        .context("写入 SOCKS5 命令结果超时")??;
    Ok(())
}

async fn bind(socket: &mut TcpStream, expected: SocketAddr) -> Result<Option<TcpStream>> {
    let local = socket.local_addr()?;
    if local.is_ipv4() != expected.is_ipv4() {
        reply(socket, Reply::AddressNotSupported, None).await?;
        return Ok(None);
    }
    let listener = match TcpListener::bind(SocketAddr::new(local.ip(), 0)).await {
        Ok(listener) => listener,
        Err(error) => {
            reply(socket, Reply::for_connect_error(error.kind()), None).await?;
            return Ok(None);
        }
    };
    reply(socket, Reply::Succeeded, Some(listener.local_addr()?)).await?;

    let accepted = timeout(BIND_TIMEOUT, async {
        loop {
            let (incoming, source) = accept_tcp(&listener).await?;
            if source == expected {
                return Ok::<_, io::Error>(incoming);
            }
        }
    });
    let result = tokio::select! {
        biased;
        _ = socket.read_u8() => return Ok(None),
        result = accepted => result,
    };
    match result {
        Ok(Ok(incoming)) => {
            tune_tcp(&incoming);
            reply(socket, Reply::Succeeded, Some(expected)).await?;
            Ok(Some(incoming))
        }
        Ok(Err(error)) => {
            reply(socket, Reply::for_connect_error(error.kind()), None).await?;
            Ok(None)
        }
        Err(_) => {
            reply(socket, Reply::HostUnreachable, None).await?;
            Ok(None)
        }
    }
}
