//! 完成 FRP 登录和工作流校验，独立驱动加密后的控制读写。

use super::{
    BoxStream, Service, TransportOrigin, WRITE_TIMEOUT,
    auth::Identity,
    proxy::ProxySet,
    session::{FrpSession, SessionParams},
};
use anyhow::{Context, Result, bail, ensure};
use std::{future::pending, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
    time::{Instant, timeout, timeout_at},
};
use tunnel_frp::{
    ControlReader, ControlRole, ControlWriter, FrpCodec, Login, LoginResp, Message, NewProxyResp,
    NewVisitorConn, NewVisitorConnResp, NewWorkConn, Pong, StartWorkConn, WireProtocol,
};

const FRP_VERSION: &str = "0.72.0";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const COMMAND_CAPACITY: usize = 128;

impl Service {
    pub(super) async fn handle(&self, stream: BoxStream, origin: TransportOrigin) -> Result<()> {
        let (codec, first) = tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => return Ok(()),
            result = timeout(
                HANDSHAKE_TIMEOUT,
                FrpCodec::accept_with_binary_udp(stream, self.args.frp_wire_protocol, true),
            ) => result.context("FRP 协议握手超时")??,
        };
        match first {
            Message::Login(login) => self.login(codec, login, origin).await,
            Message::NewWorkConn(work) => self.work(codec, work, origin).await,
            Message::NewVisitorConn(visitor) => self.visitor(codec, visitor, origin).await,
            _ => bail!("FRP 首帧类型不受支持"),
        }
    }

    async fn validate_login(
        &self,
        valid_hello: bool,
        login: &Login,
        origin: &TransportOrigin,
    ) -> Result<Identity> {
        ensure!(valid_hello, "FRP v2 控制连接缺少 ClientHello");
        ensure!(
            login.run_id.len() <= 64 && !login.run_id.chars().any(char::is_control),
            "FRP run_id 无效"
        );
        self.identify(login, origin)
            .await
            .context("FRP 登录凭据校验失败")
    }

    async fn login(
        &self,
        codec: FrpCodec<BoxStream>,
        login: Login,
        origin: TransportOrigin,
    ) -> Result<()> {
        let valid_hello = codec.protocol() != WireProtocol::V2 || codec.has_client_hello();
        let identity = match self.validate_login(valid_hello, &login, &origin).await {
            Ok(identity) => identity,
            Err(error) => {
                reject_plain(codec, login_resp(String::new(), "FRP 登录被拒绝")).await?;
                return Err(error);
            }
        };
        let run_id = if login.run_id.is_empty() {
            uuid::Uuid::new_v4().simple().to_string()
        } else {
            login.run_id
        };
        let (commands, command_rx) = mpsc::channel(COMMAND_CAPACITY);
        let session = Arc::new(FrpSession::new(
            SessionParams {
                origin,
                identity,
                protocol: codec.protocol(),
                udp_binary: codec.udp_packet_codec().is_some(),
                user: login.user,
                client_id: login.client_id,
                pool_count: login.pool_count,
            },
            commands,
        ));
        let previous = match self.registry.replace(&run_id, session.clone()).await {
            Ok(previous) => previous,
            Err(error) => {
                reject_plain(codec, login_resp(String::new(), &error.to_string())).await?;
                return Err(error);
            }
        };
        // 一串接替中的待定会话也要等上一个会话释放业务端口后才报告完成。
        if let Some(previous) = previous {
            previous.finished.cancelled().await;
        }

        let mut proxies = ProxySet::default();
        let result = tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => Ok(()),
            _ = session.identity.revoked() => Ok(()),
            _ = session.cancellation().cancelled() => Ok(()),
            _ = carrier_closed(&session.origin) => Ok(()),
            result = self.run_session(codec, run_id.clone(), command_rx, &session, &mut proxies) => result,
        };
        session.cancel();
        session.clear_work().await;
        proxies.shutdown().await;
        self.registry.finish(&run_id, &session).await;
        result
    }

    async fn work(
        &self,
        codec: FrpCodec<BoxStream>,
        work: NewWorkConn,
        origin: TransportOrigin,
    ) -> Result<()> {
        let mut codec = Some(codec);
        if let Err(error) = self.register_work(&mut codec, &work, &origin).await {
            if let Some(codec) = codec {
                let response = Message::StartWorkConn(StartWorkConn {
                    proxy_name: String::new(),
                    src_addr: String::new(),
                    dst_addr: String::new(),
                    src_port: 0,
                    dst_port: 0,
                    error: "FRP 工作连接被拒绝".into(),
                });
                let _ = reject_plain(codec, response).await;
            }
            return Err(error);
        }
        Ok(())
    }

    async fn register_work(
        &self,
        codec: &mut Option<FrpCodec<BoxStream>>,
        work: &NewWorkConn,
        origin: &TransportOrigin,
    ) -> Result<()> {
        let wire = codec.as_ref().context("FRP 工作连接缺失")?;
        ensure!(!wire.has_client_hello(), "FRP 工作连接不接受 ClientHello");
        let authentication = self.args.frp_auth_new_work_conns.then_some((
            &self.auth,
            work.timestamp,
            work.privilege_key.as_str(),
        ));
        self.registry
            .register_work(&work.run_id, origin, wire.protocol(), authentication, codec)
            .await
    }

    async fn visitor(
        &self,
        codec: FrpCodec<BoxStream>,
        request: NewVisitorConn,
        origin: TransportOrigin,
    ) -> Result<()> {
        let admitted = self
            .registry
            .visitor(&request.run_id, &origin, codec.protocol())
            .await;
        let session = match admitted {
            Ok(session) => session,
            Err(error) => {
                let response = Message::NewVisitorConnResp(NewVisitorConnResp {
                    proxy_name: request.proxy_name,
                    error: "FRP 私有代理来访连接被拒绝".into(),
                });
                let _ = reject_plain(codec, response).await;
                return Err(error);
            }
        };
        tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => Ok(()),
            _ = carrier_closed(&origin) => Ok(()),
            _ = session.cancellation().cancelled() => Ok(()),
            result = self.business.serve_visitor(codec, request, session.clone(), origin.peer, origin.local) => result,
        }
    }

    async fn run_session(
        &self,
        mut codec: FrpCodec<BoxStream>,
        run_id: String,
        command_rx: mpsc::Receiver<Message>,
        session: &Arc<FrpSession>,
        proxies: &mut ProxySet,
    ) -> Result<()> {
        // 客户端读完 LoginResp 后即可连接工作流，发送前发布可用状态。
        session.activate()?;
        write_plain(&mut codec, login_resp(run_id, "")).await?;
        let _presence = session
            .managed_id()
            .map(|id| self.ingress.state().compat_online.register(id));
        let (reader, writer) = codec
            .into_control(session.token().as_bytes(), ControlRole::Server)?
            .into_split();
        tokio::select! {
            result = self.read_control(reader, session, proxies) => result,
            result = write_control(writer, command_rx) => result,
        }
    }

    async fn read_control<R: AsyncRead + Unpin>(
        &self,
        mut reader: ControlReader<R>,
        session: &Arc<FrpSession>,
        proxies: &mut ProxySet,
    ) -> Result<()> {
        let heartbeat = self
            .args
            .heartbeat_timeout(session.origin.carrier.is_some());
        let mut deadline = heartbeat.map(|duration| Instant::now() + duration);
        loop {
            let message = match deadline {
                Some(deadline) => timeout_at(deadline, reader.read_message())
                    .await
                    .context("FRP 心跳超时")??,
                None => reader.read_message().await?,
            };
            let response = match message {
                Message::Ping(ping) => {
                    let valid = if self.args.frp_auth_heartbeats {
                        session.identity.verify_scope(
                            &self.auth,
                            ping.timestamp,
                            &ping.privilege_key,
                        )
                    } else {
                        Ok(())
                    };
                    let error = match valid {
                        Ok(()) => {
                            deadline = heartbeat.map(|duration| Instant::now() + duration);
                            ""
                        }
                        Err(error) => {
                            tracing::warn!(%error, "FRP 心跳凭据校验失败");
                            "FRP 心跳验证失败"
                        }
                    };
                    Some(Message::Pong(Pong {
                        error: error.into(),
                    }))
                }
                Message::NewProxy(proxy) => {
                    let proxy_name = proxy.proxy_name.clone();
                    let requested_port = proxy.remote_port;
                    let response = match proxies.install(self, session, proxy).await {
                        Ok(address) => NewProxyResp {
                            proxy_name,
                            remote_addr: address,
                            error: String::new(),
                        },
                        Err(error) => {
                            tracing::warn!(
                                proxy = ?proxy_name,
                                requested_port,
                                error = %format_args!("{error:#}"),
                                "FRP 业务代理注册失败"
                            );
                            NewProxyResp {
                                proxy_name,
                                remote_addr: String::new(),
                                error: error.to_string(),
                            }
                        }
                    };
                    Some(Message::NewProxyResp(response))
                }
                Message::NatHoleVisitor(input) => {
                    self.nat.visitor(session, input).await?;
                    None
                }
                Message::NatHoleClient(input) => {
                    self.nat.client(session, input);
                    None
                }
                Message::NatHoleReport(input) => {
                    self.nat.report(session, input);
                    None
                }
                Message::CloseProxy(close) => {
                    proxies.close(&close.proxy_name).await;
                    None
                }
                _ => bail!("FRP 控制连接收到不支持的消息"),
            };
            if let Some(response) = response {
                session.send(response).await?;
            }
        }
    }
}

async fn carrier_closed(origin: &TransportOrigin) {
    match &origin.carrier {
        Some(carrier) => carrier.cancelled().await,
        None => pending().await,
    }
}

fn login_resp(run_id: String, error: &str) -> Message {
    Message::LoginResp(LoginResp {
        version: FRP_VERSION.into(),
        run_id,
        error: error.into(),
    })
}

async fn write_plain(codec: &mut FrpCodec<BoxStream>, message: Message) -> Result<()> {
    timeout(WRITE_TIMEOUT, codec.write_message(&message))
        .await
        .context("写入 FRP 握手响应超时")??;
    Ok(())
}

pub(super) async fn reject_plain(mut codec: FrpCodec<BoxStream>, message: Message) -> Result<()> {
    write_plain(&mut codec, message).await?;
    // 发送写方向的 FIN，让复用流交付拒绝帧后再结束。
    let _ = timeout(WRITE_TIMEOUT, codec.into_inner().shutdown()).await;
    Ok(())
}

async fn write_control<W: AsyncWrite + Unpin>(
    mut writer: ControlWriter<W>,
    mut commands: mpsc::Receiver<Message>,
) -> Result<()> {
    while let Some(message) = commands.recv().await {
        timeout(WRITE_TIMEOUT, writer.write_message(&message))
            .await
            .context("写入 FRP 控制消息超时")??;
    }
    Ok(())
}
