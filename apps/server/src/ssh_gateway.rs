//! 独立的 SSH 反向接入入口与会话监督

mod config;
mod forwarding;
mod managed;
mod policy;
mod reload;

use std::{
    borrow::Cow,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use clap::Args;
use russh::{MethodKind, MethodSet, Preferred, kex, keys::HashAlg, server};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    task::JoinSet,
    time::{Instant, sleep_until, timeout, timeout_at},
};

use crate::{DatabaseArgs, run::signal};
use forwarding::SessionHandler;
use policy::Policy;

const AUTH_TIMEOUT: Duration = Duration::from_secs(15);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_SESSION_FLOWS: usize = 32;

/// SSH 接入使用独立进程和固定端口授权
#[derive(Args)]
pub(crate) struct SshGatewayArgs {
    /// SSH 认证入口地址
    #[arg(
        long,
        env = "TUNNEL_SSH_GATEWAY_LISTEN",
        default_value = "0.0.0.0:7022"
    )]
    listen: SocketAddr,
    /// 本地主机私钥和用户授权配置，默认读取当前目录的 ssh-gateway.yml。
    #[arg(long, conflicts_with = "managed_host_key")]
    config: Option<PathBuf>,
    /// 平台授权模式的 Ed25519 主机私钥
    #[arg(long, requires_all = ["managed_forward_bind", "managed_forward_ports"])]
    managed_host_key: Option<PathBuf>,
    /// 平台授权模式允许绑定的业务地址
    #[arg(long, requires = "managed_host_key")]
    managed_forward_bind: Option<IpAddr>,
    /// 平台授权模式可用业务端口，使用逗号分隔
    #[arg(long, requires = "managed_host_key", value_delimiter = ',')]
    managed_forward_ports: Vec<u16>,
    #[command(flatten)]
    database: DatabaseArgs,
    /// 并发 SSH 连接上限，含未认证连接
    #[arg(long, default_value_t = 128, value_parser = clap::value_parser!(u16).range(1..=1024))]
    max_sessions: u16,
    /// 反向 TCP 流全局上限
    #[arg(long, default_value_t = 512, value_parser = clap::value_parser!(u16).range(1..=4096))]
    max_flows: u16,
}

impl SshGatewayArgs {
    /// 返回默认日志目录及托管授权模式使用的 SQLite 数据目录
    pub(crate) fn log_paths(&self) -> Result<(PathBuf, Option<PathBuf>)> {
        let data = self.database.data.resolve()?;
        let default_log_path = tunnel_config::default_log_path(&data);
        let managed_sqlite = self.managed_host_key.is_some()
            && matches!(self.database.database, crate::Driver::Sqlite);
        Ok((default_log_path, managed_sqlite.then_some(data)))
    }
}

/// 加载当前 SSH 主机密钥和授权策略，并监督监听与连接任务
pub(crate) async fn serve(args: SshGatewayArgs) -> Result<()> {
    ensure!(args.listen.port() != 0, "SSH 认证入口须使用固定端口");
    let (key, users, source) = managed::open_policy(&args).await?;
    let host_fingerprint = key.fingerprint(HashAlg::Sha256);
    let mut config = server::Config::default();
    config.methods = MethodSet::from(&[MethodKind::PublicKey][..]);
    config.keys = vec![key];
    config.preferred = Preferred {
        kex: Cow::Borrowed(&[
            kex::MLKEM768X25519_SHA256,
            kex::EXTENSION_SUPPORT_AS_SERVER,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ]),
        ..Preferred::default()
    };
    config.max_auth_attempts = 6;
    config.keepalive_interval = Some(Duration::from_secs(15));
    config.keepalive_max = 3;
    config.inactivity_timeout = Some(Duration::from_secs(90));
    config.channel_buffer_size = 16;
    config.event_buffer_size = 32;
    let config = Arc::new(config);
    let listener = TcpListener::bind(args.listen)
        .await
        .context("绑定 SSH 网关入口")?;
    let identities = users.len();
    let policy = Arc::new(Policy::new(users));
    let reload = source.watch(policy.clone());
    tokio::pin!(reload);
    let slots = Arc::new(Semaphore::new(args.max_sessions.into()));
    let flow_slots = Arc::new(Semaphore::new(args.max_flows.into()));
    let mut sessions = JoinSet::new();
    let shutdown = signal::shutdown();
    tokio::pin!(shutdown);

    tracing::info!(
        address = %args.listen,
        %host_fingerprint,
        identities,
        "SSH 反向转发网关已就绪"
    );
    let result = loop {
        tokio::select! {
            result = &mut shutdown => break result,
            result = &mut reload => break result,
            Some(result) = sessions.join_next(), if !sessions.is_empty() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "SSH 会话监督任务异常结束");
                }
            }
            accepted = tunnel_transport::accept_tcp(&listener) => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => break Err(error).context("接受 SSH 网关连接"),
                };
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    continue;
                };
                let config = config.clone();
                let policy = policy.clone();
                let flow_slots = flow_slots.clone();
                sessions.spawn(async move {
                    if let Err(error) = serve_connection(config, stream, policy, flow_slots, slot).await {
                        tracing::debug!(%peer, %error, "SSH 网关会话结束");
                    }
                });
            }
        }
    };
    drop(listener);
    sessions.shutdown().await;
    result
}

async fn serve_connection(
    config: Arc<server::Config>,
    stream: TcpStream,
    policy: Arc<Policy>,
    flow_slots: Arc<Semaphore>,
    slot: OwnedSemaphorePermit,
) -> Result<()> {
    let deadline = Instant::now() + AUTH_TIMEOUT;
    stream.set_nodelay(true)?;
    let socket = stream.into_std()?;
    let guard = ShutdownSocket(socket.try_clone()?);
    let stream = TcpStream::from_std(socket)?;
    let (auth, authenticated) = oneshot::channel();
    let (accepted, mut incoming) = mpsc::channel(MAX_SESSION_FLOWS);
    let abort = Arc::new(Notify::new());
    let handler = SessionHandler::new(policy, auth, accepted, flow_slots, abort.clone(), slot);
    let mut session = timeout_at(deadline, server::run_stream(config, stream, handler))
        .await
        .context("SSH 握手超时")??;

    let auth_result = tokio::select! {
        result = &mut session => return result,
        result = authenticated => result.context("SSH 认证会话提前结束"),
        _ = sleep_until(deadline) => Err(anyhow::anyhow!("SSH 认证超时")),
    };
    let key = match auth_result {
        Ok(key) => key,
        Err(error) => {
            drop(guard);
            let _ = timeout(CLOSE_TIMEOUT, session).await;
            return Err(error);
        }
    };

    let handle = session.handle();
    let mut flows = JoinSet::new();
    let revoked = key.revoked();
    tokio::pin!(revoked);
    let result = loop {
        tokio::select! {
            result = &mut session => return result,
            _ = &mut revoked => break Ok(()),
            _ = abort.notified() => break Err(anyhow::anyhow!("SSH 转发会话无法继续")),
            Some(result) = flows.join_next(), if !flows.is_empty() => {
                if let Err(error) = result {
                    break Err(error).context("SSH 转发任务异常结束");
                }
            }
            Some(flow) = incoming.recv() => {
                let handle = handle.clone();
                let abort = abort.clone();
                flows.spawn(async move {
                    flow.run(handle, abort).await;
                });
            }
        }
    };
    drop(guard);
    drop(incoming);
    flows.shutdown().await;
    let _ = timeout(CLOSE_TIMEOUT, session).await;
    result
}

/// russh 的协议循环运行在库任务中，外层取消时同步关闭底层套接字
struct ShutdownSocket(std::net::TcpStream);

impl Drop for ShutdownSocket {
    fn drop(&mut self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}
