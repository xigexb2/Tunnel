//! FRP v0.72.0 客户端兼容入口。
//!
//! 控制协议使用独立监听。业务映射事件由后续适配层接入统一 Tunnel
//! `NativeIngress`，因此此入口不会占用业务端口池。

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, ValueEnum};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Mutex, Notify, mpsc, oneshot},
    task::{JoinHandle, JoinSet},
};
use tunnel_frp::{
    CloseProxy, FrpCodec, LoginResp, Message, NewProxyResp, Pong, ReqWorkConn, StartWorkConn,
    WireProtocol, verify_auth_key,
};

const MAX_POOL_COUNT: i32 = 64;

type WorkConnection = FrpCodec<TcpStream>;

#[derive(Default)]
struct FrpRegistry {
    sessions: Mutex<HashMap<String, Arc<FrpSession>>>,
}

struct FrpSession {
    commands: mpsc::Sender<Message>,
    work: Mutex<VecDeque<WorkConnection>>,
    work_ready: Notify,
    closed: tokio::sync::watch::Sender<bool>,
    proxies: Mutex<HashMap<String, ProxyHandle>>,
}

struct ProxyHandle {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl FrpSession {
    fn new(commands: mpsc::Sender<Message>) -> Self {
        let (closed, _) = tokio::sync::watch::channel(false);
        Self {
            commands,
            work: Mutex::default(),
            work_ready: Notify::new(),
            closed,
            proxies: Mutex::default(),
        }
    }

    async fn request_work(&self) -> Result<WorkConnection> {
        loop {
            if let Some(work) = self.work.lock().await.pop_front() {
                return Ok(work);
            }
            let notified = self.work_ready.notified();
            self.commands
                .send(Message::ReqWorkConn(ReqWorkConn {}))
                .await
                .context("FRP 控制连接已关闭")?;
            let mut closed = self.closed.subscribe();
            tokio::select! {
                _ = notified => {},
                _ = closed.changed() => bail!("FRP 控制连接已关闭"),
            }
        }
    }

    async fn register_work(&self, work: WorkConnection) {
        let mut queue = self.work.lock().await;
        if queue.len() >= MAX_POOL_COUNT as usize {
            return;
        }
        queue.push_back(work);
        self.work_ready.notify_one();
    }

    async fn stop_proxies(&self) {
        let proxies = std::mem::take(&mut *self.proxies.lock().await);
        for (_, proxy) in proxies {
            let _ = proxy.stop.send(());
            let _ = proxy.task.await;
        }
    }

    async fn close(&self) {
        let _ = self.closed.send(true);
        self.work.lock().await.clear();
        self.stop_proxies().await;
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(super) enum FrpWireProtocol {
    V1,
    V2,
}

impl From<FrpWireProtocol> for WireProtocol {
    fn from(value: FrpWireProtocol) -> Self {
        match value {
            FrpWireProtocol::V1 => Self::V1,
            FrpWireProtocol::V2 => Self::V2,
        }
    }
}

#[derive(Args, Clone)]
pub(super) struct FrpArgs {
    /// 启用 FRP v0.72.0 客户端接入。
    #[arg(long, env = "TUNNEL_FRP_ENABLED")]
    pub(super) frp_enabled: bool,
    /// FRP 控制、TCP、WebSocket 和 WSS 入口。
    #[arg(long, default_value = "0.0.0.0:9657")]
    pub(super) frp_control: SocketAddr,
    /// FRP KCP 入口。业务适配层接入后启用。
    #[arg(long)]
    pub(super) frp_kcp: Option<SocketAddr>,
    /// FRP QUIC 入口。业务适配层接入后启用。
    #[arg(long)]
    pub(super) frp_quic: Option<SocketAddr>,
    /// FRP wire protocol。
    #[arg(long, value_enum, default_value = "v1")]
    pub(super) frp_wire_protocol: FrpWireProtocol,
    /// FRP token 文件。未设置时允许无 token 的开发连接。
    #[arg(long, env = "TUNNEL_FRP_AUTH_TOKEN_FILE")]
    pub(super) frp_auth_token_file: Option<PathBuf>,
}

impl FrpArgs {
    pub(super) fn reserved_tcp_endpoints(&self) -> Vec<(&'static str, Option<SocketAddr>)> {
        if self.frp_enabled {
            vec![("FRP 控制", Some(self.frp_control))]
        } else {
            Vec::new()
        }
    }

    pub(super) fn reserved_udp_endpoints(&self) -> Vec<(&'static str, Option<SocketAddr>)> {
        if self.frp_enabled {
            vec![("FRP KCP", self.frp_kcp), ("FRP QUIC", self.frp_quic)]
        } else {
            Vec::new()
        }
    }

    fn token(&self) -> Result<Option<String>> {
        let Some(path) = &self.frp_auth_token_file else {
            return Ok(None);
        };
        let token = std::fs::read_to_string(path)
            .with_context(|| format!("读取 FRP token 文件 {}", path.display()))?;
        let token = token.trim();
        ensure!(!token.is_empty(), "FRP token 文件不能为空");
        Ok(Some(token.to_owned()))
    }
}

pub(super) struct FrpListener {
    listener: Option<TcpListener>,
    kcp: Option<UdpSocket>,
    quic: Option<UdpSocket>,
    protocol: WireProtocol,
    token: Option<Arc<str>>,
    registry: Arc<FrpRegistry>,
    bind_ip: IpAddr,
}

impl FrpListener {
    pub(super) async fn bind(args: FrpArgs) -> Result<Self> {
        if !args.frp_enabled {
            return Ok(Self {
                listener: None,
                kcp: None,
                quic: None,
                protocol: args.frp_wire_protocol.into(),
                token: None,
                registry: Arc::new(FrpRegistry::default()),
                bind_ip: IpAddr::from([127, 0, 0, 1]),
            });
        }
        let bind_ip = args.frp_control.ip();
        let listener = TcpListener::bind(args.frp_control)
            .await
            .with_context(|| format!("绑定 FRP 控制入口 {}", args.frp_control))?;
        let kcp = match args.frp_kcp {
            Some(address) => Some(
                UdpSocket::bind(address)
                    .await
                    .context("绑定 FRP KCP 入口")?,
            ),
            None => None,
        };
        let quic = match args.frp_quic {
            Some(address) => Some(
                UdpSocket::bind(address)
                    .await
                    .context("绑定 FRP QUIC 入口")?,
            ),
            None => None,
        };
        let token = args.token()?.map(Arc::<str>::from);
        tracing::info!(address = %args.frp_control, wire = %WireProtocol::from(args.frp_wire_protocol), "FRP 兼容入口已启用");
        Ok(Self {
            listener: Some(listener),
            kcp,
            quic,
            protocol: args.frp_wire_protocol.into(),
            token,
            registry: Arc::new(FrpRegistry::default()),
            bind_ip,
        })
    }

    pub(super) async fn run(self) -> Result<()> {
        let Some(listener) = self.listener else {
            return std::future::pending().await;
        };
        let _kcp = self.kcp;
        let _quic = self.quic;
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (stream, peer) = accepted.context("接受 FRP 客户端连接")?;
                    let protocol = self.protocol;
                    let token = self.token.clone();
                    let registry = self.registry.clone();
                    let bind_ip = self.bind_ip;
                    tasks.spawn(async move {
                        if let Err(error) = handle_with_registry(
                            stream,
                            protocol,
                            token,
                            registry,
                            bind_ip,
                        )
                        .await
                        {
                            tracing::debug!(%peer, %error, "FRP 客户端连接结束");
                        }
                    });
                }
                Some(result) = tasks.join_next() => if let Err(error) = result {
                    tracing::warn!(%error, "FRP 客户端任务异常退出");
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn accepts_login_and_answers_ping() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address");
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            handle(stream, WireProtocol::V1, None).await
        });
        let stream = TcpStream::connect(address).await.expect("connect");
        let mut client = FrpCodec::new(stream, WireProtocol::V1);
        client
            .write_message(&Message::Login(tunnel_frp::Login {
                version: "0.72.0".into(),
                timestamp: 1,
                ..Default::default()
            }))
            .await
            .expect("login");
        let Message::LoginResp(response) = client.read_message().await.expect("login response")
        else {
            panic!("unexpected login response");
        };
        assert!(response.error.is_empty());
        client
            .write_message(&Message::Ping(tunnel_frp::Ping::default()))
            .await
            .expect("ping");
        assert!(matches!(
            client.read_message().await.expect("pong"),
            Message::Pong(_)
        ));
        drop(client);
        task.abort();
    }
}

async fn handle(stream: TcpStream, protocol: WireProtocol, token: Option<Arc<str>>) -> Result<()> {
    let bind_ip = stream.local_addr()?.ip();
    handle_with_registry(
        stream,
        protocol,
        token,
        Arc::new(FrpRegistry::default()),
        bind_ip,
    )
    .await
}

async fn handle_with_registry(
    stream: TcpStream,
    protocol: WireProtocol,
    token: Option<Arc<str>>,
    registry: Arc<FrpRegistry>,
    bind_ip: IpAddr,
) -> Result<()> {
    // 先用完整连接读取首帧。v2 的 ClientHello 需要在 read_message 内回写
    // ServerHello，随后只有控制连接才拆分读写方向以避免请求工作连接时阻塞读取。
    let mut codec = FrpCodec::new(stream, protocol);
    let first = codec.read_message().await?;
    match first {
        Message::Login(login) => {
            handle_login(codec, login, protocol, token, registry, bind_ip).await
        }
        Message::NewWorkConn(work) => handle_work_conn(codec, work, token, registry).await,
        _ => bail!("FRP 首帧必须是 Login 或 NewWorkConn"),
    }
}

async fn handle_work_conn(
    codec: WorkConnection,
    work: tunnel_frp::NewWorkConn,
    token: Option<Arc<str>>,
    registry: Arc<FrpRegistry>,
) -> Result<()> {
    if let Some(token) = token.as_deref() {
        ensure!(
            verify_auth_key(token, work.timestamp, &work.privilege_key),
            "FRP 工作连接 token 校验失败"
        );
    }
    ensure!(!work.run_id.is_empty(), "FRP 工作连接缺少 run_id");
    let session = registry
        .sessions
        .lock()
        .await
        .get(&work.run_id)
        .cloned()
        .context("FRP 控制连接不存在")?;
    session.register_work(codec).await;
    Ok(())
}

async fn handle_login(
    codec: FrpCodec<TcpStream>,
    login: tunnel_frp::Login,
    protocol: WireProtocol,
    token: Option<Arc<str>>,
    registry: Arc<FrpRegistry>,
    bind_ip: IpAddr,
) -> Result<()> {
    if let Some(token) = token.as_deref() {
        ensure!(
            verify_auth_key(token, login.timestamp, &login.privilege_key),
            "FRP 登录 token 校验失败"
        );
    }
    let run_id = if login.run_id.is_empty() {
        uuid::Uuid::new_v4().to_string()
    } else {
        login.run_id
    };
    let mut codec = codec;
    codec
        .write_message(&Message::LoginResp(LoginResp {
            version: "0.72.0".into(),
            run_id: run_id.clone(),
            error: String::new(),
        }))
        .await?;

    let (commands, mut command_rx) = mpsc::channel(128);
    let session = Arc::new(FrpSession::new(commands));
    let pool_count = login.pool_count.clamp(0, MAX_POOL_COUNT) as usize;
    for _ in 0..pool_count {
        session
            .commands
            .send(Message::ReqWorkConn(ReqWorkConn {}))
            .await
            .context("FRP 控制连接已关闭")?;
    }
    if let Some(previous) = registry
        .sessions
        .lock()
        .await
        .insert(run_id.clone(), session.clone())
    {
        previous.close().await;
    }
    let stream = codec.into_inner();
    let (read_half, write_half) = stream.into_split();
    let mut reader = FrpCodec::new(read_half, protocol);
    reader.mark_v2_magic_consumed();
    let mut writer = FrpCodec::new(write_half, protocol);
    let result = run_control(
        &mut reader,
        &mut writer,
        &mut command_rx,
        &session,
        protocol,
        token,
        bind_ip,
    )
    .await;
    let _ = session.closed.send(true);
    session.stop_proxies().await;
    let mut sessions = registry.sessions.lock().await;
    if sessions
        .get(&run_id)
        .is_some_and(|current| Arc::ptr_eq(current, &session))
    {
        sessions.remove(&run_id);
    }
    result
}

async fn run_control(
    reader: &mut FrpCodec<tokio::net::tcp::OwnedReadHalf>,
    writer: &mut FrpCodec<tokio::net::tcp::OwnedWriteHalf>,
    commands: &mut mpsc::Receiver<Message>,
    session: &Arc<FrpSession>,
    protocol: WireProtocol,
    token: Option<Arc<str>>,
    bind_ip: IpAddr,
) -> Result<()> {
    loop {
        tokio::select! {
            message = reader.read_message_after_handshake() => match message? {
                Message::Ping(ping) => {
                    if let Some(token) = token.as_deref() {
                        ensure!(
                            verify_auth_key(token, ping.timestamp, &ping.privilege_key),
                            "FRP 心跳 token 校验失败"
                        );
                    }
                    writer
                        .write_message_after_handshake(&Message::Pong(Pong {
                            error: String::new(),
                        }))
                        .await?;
                }
                Message::NewProxy(proxy) => {
                    let proxy_name = proxy.proxy_name.clone();
                    let response = match install_proxy(session, proxy, bind_ip, protocol).await {
                        Ok(address) => NewProxyResp {
                            proxy_name,
                            remote_addr: address.to_string(),
                            error: String::new(),
                        },
                        Err(error) => NewProxyResp {
                            proxy_name,
                            remote_addr: String::new(),
                            error: error.to_string(),
                        },
                    };
                    writer
                        .write_message_after_handshake(&Message::NewProxyResp(response))
                        .await?;
                }
                Message::CloseProxy(close) => close_proxy(session, close).await,
                Message::NewWorkConn(_) => bail!("FRP 控制连接不能承载工作连接"),
                Message::ReqWorkConn(_) | Message::StartWorkConn(_) | Message::NewProxyResp(_) => {
                    bail!("FRP 控制连接收到不支持的消息")
                }
                Message::Login(_) | Message::LoginResp(_) | Message::Pong(_) => {
                    bail!("FRP 控制连接收到重复握手消息")
                }
            },
            command = commands.recv() => match command {
                Some(command) => writer.write_message_after_handshake(&command).await?,
                None => bail!("FRP 控制命令通道已关闭"),
            },
        }
    }
}

async fn install_proxy(
    session: &Arc<FrpSession>,
    proxy: tunnel_frp::NewProxy,
    bind_ip: IpAddr,
    protocol: WireProtocol,
) -> Result<SocketAddr> {
    ensure!(
        !proxy.proxy_name.is_empty(),
        "FRP TCP proxy 缺少 proxy_name"
    );
    ensure!(proxy.proxy_type == "tcp", "仅支持 FRP tcp proxy");
    ensure!(
        proxy.remote_port > 0 && proxy.remote_port <= i32::from(u16::MAX),
        "FRP TCP proxy remote_port 无效"
    );
    ensure!(
        !proxy.use_encryption,
        "FRP TCP proxy 暂不支持 use_encryption"
    );
    ensure!(
        !proxy.use_compression,
        "FRP TCP proxy 暂不支持 use_compression"
    );
    let remote_port = proxy.remote_port as u16;
    {
        let proxies = session.proxies.lock().await;
        ensure!(
            !proxies.contains_key(&proxy.proxy_name),
            "FRP proxy 名称已存在"
        );
    }
    let listener = TcpListener::bind(SocketAddr::new(bind_ip, remote_port))
        .await
        .with_context(|| format!("绑定 FRP TCP proxy 端口 {remote_port}"))?;
    let actual = listener.local_addr()?;
    let (stop, stop_rx) = oneshot::channel();
    let name = proxy.proxy_name.clone();
    let task = tokio::spawn(run_proxy(listener, session.clone(), name.clone(), stop_rx));
    let old = session
        .proxies
        .lock()
        .await
        .insert(name, ProxyHandle { stop, task });
    if let Some(old) = old {
        let _ = old.stop.send(());
        old.task.abort();
    }
    tracing::info!(port = actual.port(), proxy = %proxy.proxy_name, %protocol, "FRP TCP proxy 已启用");
    Ok(actual)
}

async fn close_proxy(session: &Arc<FrpSession>, close: CloseProxy) {
    if let Some(proxy) = session.proxies.lock().await.remove(&close.proxy_name) {
        let _ = proxy.stop.send(());
        let _ = proxy.task.await;
    }
}

async fn run_proxy(
    listener: TcpListener,
    session: Arc<FrpSession>,
    proxy_name: String,
    mut stop: oneshot::Receiver<()>,
) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _ = &mut stop => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    tasks.spawn(forward_proxy(stream, peer, session.clone(), proxy_name.clone()));
                }
                Err(error) => {
                    tracing::debug!(%error, proxy = %proxy_name, "FRP TCP proxy 接受连接失败");
                    break;
                }
            },
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::debug!(%error, proxy = %proxy_name, "FRP TCP proxy 会话结束");
            },
        }
    }
    tasks.abort_all();
    while let Some(result) = tasks.join_next().await {
        if let Err(error) = result {
            tracing::debug!(%error, proxy = %proxy_name, "回收 FRP TCP proxy 会话失败");
        }
    }
}

async fn forward_proxy(
    mut visitor: TcpStream,
    peer: SocketAddr,
    session: Arc<FrpSession>,
    proxy_name: String,
) {
    let destination = match visitor.local_addr() {
        Ok(address) => address,
        Err(error) => {
            tracing::debug!(%error, proxy = %proxy_name, "读取 FRP TCP proxy 目标地址失败");
            return;
        }
    };
    let mut work = match tokio::time::timeout(
        std::time::Duration::from_secs(15),
        session.request_work(),
    )
    .await
    {
        Ok(Ok(work)) => work,
        Ok(Err(error)) => {
            tracing::debug!(%error, proxy = %proxy_name, "FRP TCP proxy 获取工作连接失败");
            return;
        }
        Err(error) => {
            tracing::debug!(%error, proxy = %proxy_name, "FRP TCP proxy 获取工作连接超时");
            return;
        }
    };
    let start = StartWorkConn {
        proxy_name,
        src_addr: peer.ip().to_string(),
        dst_addr: destination.ip().to_string(),
        src_port: peer.port(),
        dst_port: destination.port(),
        error: String::new(),
    };
    if let Err(error) = work.write_message(&Message::StartWorkConn(start)).await {
        tracing::debug!(%error, "FRP TCP proxy 写入 StartWorkConn 失败");
        return;
    }
    let mut work = work.into_inner();
    if let Err(error) = tokio::io::copy_bidirectional(&mut visitor, &mut work).await {
        tracing::debug!(%error, "FRP TCP proxy 转发结束");
    }
    let _ = work.shutdown().await;
}
