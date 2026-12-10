//! FRP v0.72.0 客户端兼容入口。
//!
//! 控制协议使用独立监听。业务映射事件由后续适配层接入统一 Tunnel
//! `NativeIngress`，因此此入口不会占用业务端口池。

use anyhow::{Context, Result, ensure};
use clap::{Args, ValueEnum};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
};
use tunnel_frp::{FrpCodec, LoginResp, Message, NewProxyResp, Pong, WireProtocol, verify_auth_key};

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
            });
        }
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
                    tasks.spawn(async move {
                        if let Err(error) = handle(stream, protocol, token).await {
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
    let mut codec = FrpCodec::new(stream, protocol);
    let login = match codec.read_message().await? {
        Message::Login(login) => login,
        _ => anyhow::bail!("FRP 首帧不是 Login"),
    };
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
    codec
        .write_message(&Message::LoginResp(LoginResp {
            version: "0.72.0".into(),
            run_id,
            error: String::new(),
        }))
        .await?;
    loop {
        match codec.read_message().await? {
            Message::Ping(ping) => {
                if let Some(token) = token.as_deref() {
                    ensure!(
                        verify_auth_key(token, ping.timestamp, &ping.privilege_key),
                        "FRP 心跳 token 校验失败"
                    );
                }
                codec.write_message(&Message::Pong(Pong::default())).await?;
            }
            Message::NewProxy(proxy) => {
                codec
                    .write_message(&Message::NewProxyResp(NewProxyResp {
                        proxy_name: proxy.proxy_name,
                        error: "FRP 业务映射适配器尚未安装".into(),
                        remote_addr: String::new(),
                    }))
                    .await?;
            }
            Message::CloseProxy(_) | Message::ReqWorkConn(_) | Message::NewWorkConn(_) => {}
            _ => anyhow::bail!("FRP 控制连接收到不支持的消息"),
        }
    }
}
