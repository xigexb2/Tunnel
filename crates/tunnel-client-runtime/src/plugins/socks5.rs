//! SOCKS5 回环监听，经过用户名和密码认证后连接固定 TCP 上游

mod credentials;
mod protocol;

use super::proxy_targets::Targets;
use anyhow::{Context, Result, ensure};
use credentials::Credentials;
use protocol::Reply;
use std::{collections::BTreeMap, io, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tunnel_transport::tune_tcp;

const MAX_CONNECTIONS: usize = 128;
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const REPLY_TIMEOUT: Duration = Duration::from_secs(5);

/// 在启动时加载认证摘要和固定目标，运行时仅按请求地址查表
pub struct Socks5 {
    credentials: Credentials,
    targets: Targets,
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
        })
    }

    /// 限制活动会话数，监听停止时终止对应的会话任务
    pub async fn serve(self, listener: TcpListener) -> Result<()> {
        let local = listener.local_addr()?;
        ensure!(
            local.ip().is_loopback() && local.port() != 0,
            "SOCKS5 插件仅允许监听非零回环端口"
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
                accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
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
        let Some(address) = timeout(NEGOTIATION_TIMEOUT, self.negotiate(&mut socket))
            .await
            .context("等待 SOCKS5 认证或请求超时")??
        else {
            return Ok(());
        };
        let Some(mut upstream) = self.connect(&mut socket, address).await? else {
            return Ok(());
        };
        // 请求解析精确读取每个字段，提前到达的业务数据仍保留在套接字内
        copy_bidirectional(&mut socket, &mut upstream).await?;
        Ok(())
    }

    async fn negotiate(&self, socket: &mut TcpStream) -> io::Result<Option<SocketAddr>> {
        if !protocol::authenticate(socket, &self.credentials).await? {
            return Ok(None);
        }
        let key = match protocol::read_request(socket).await? {
            Ok(key) => key,
            Err(reply) => {
                protocol::write_reply(socket, reply, None).await?;
                return Ok(None);
            }
        };
        let allowed = self.targets.get(&key);
        if allowed.is_none() {
            protocol::write_reply(socket, Reply::NotAllowed, None).await?;
        }
        Ok(allowed)
    }

    async fn connect(
        &self,
        socket: &mut TcpStream,
        address: SocketAddr,
    ) -> Result<Option<TcpStream>> {
        // 仅使用预先登记的目标地址，不解析客户端提供的名称
        let (reply, bound, upstream) =
            match timeout(DIAL_TIMEOUT, TcpStream::connect(address)).await {
                Ok(Ok(stream)) => {
                    let bound = stream.local_addr()?;
                    tune_tcp(&stream);
                    (Reply::Succeeded, Some(bound), Some(stream))
                }
                Ok(Err(error)) => (Reply::for_connect_error(error.kind()), None, None),
                Err(_) => (Reply::HostUnreachable, None, None),
            };
        timeout(REPLY_TIMEOUT, protocol::write_reply(socket, reply, bound))
            .await
            .context("写入 SOCKS5 建连结果超时")??;
        Ok(upstream)
    }
}
