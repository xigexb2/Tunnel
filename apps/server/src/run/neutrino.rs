//! 中微子 Proxy 2.0.3 明文 TCP 与 TLS 接入，由网关代次持有。

#[path = "neutrino_tls/material.rs"]
mod tls;

use anyhow::{Context, Result, bail};
use clap::Args;
use std::{future::pending, net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tokio_rustls::TlsAcceptor;
use tunnel_gateway::{
    NativeIngress,
    neutrino::{
        DEFAULT_MAX_FRAME_LENGTH, DEFAULT_TLS_LISTEN, NeutrinoBusiness, NeutrinoConfig,
        NeutrinoListeners, NeutrinoMappings, NeutrinoRuntime, StaticAuthenticator,
    },
};
use tunnel_session::State;
use tunnel_storage::Database;

#[derive(Args, Clone)]
pub(super) struct NeutrinoArgs {
    /// 启用中微子 Proxy 2.0.3 客户端接入。
    #[arg(long, env = "TUNNEL_NEUTRINO_ENABLED")]
    pub(super) neutrino_enabled: bool,
    /// 中微子明文 TCP 入口，默认端口 9655。
    #[arg(
        long,
        env = "TUNNEL_NEUTRINO_PLAIN_LISTEN",
        default_value = "0.0.0.0:9655"
    )]
    pub(super) neutrino_plain_listen: SocketAddr,
    /// 中微子 TLS TCP 入口。提供证书和私钥时默认监听 0.0.0.0:9656。
    #[arg(long, env = "TUNNEL_NEUTRINO_TLS_LISTEN")]
    pub(super) neutrino_tls_listen: Option<SocketAddr>,
    /// 中微子 TLS PEM 证书链，与 TLS 私钥成对配置。
    #[arg(long, env = "TUNNEL_NEUTRINO_TLS_CERT", value_name = "FILE")]
    pub(super) neutrino_tls_cert: Option<PathBuf>,
    /// 中微子 TLS PEM 私钥，与 TLS 证书链成对配置。
    #[arg(long, env = "TUNNEL_NEUTRINO_TLS_KEY", value_name = "FILE")]
    pub(super) neutrino_tls_key: Option<PathBuf>,
    /// 中微子凭据文件，每行格式为 license_key,client_id,provider_id，client_id 可留空。
    #[arg(long, env = "TUNNEL_NEUTRINO_AUTH_FILE", value_name = "FILE")]
    pub(super) neutrino_auth_file: Option<PathBuf>,
    /// 中微子 TCP/UDP 业务映射 JSON 文件。
    #[arg(long, env = "TUNNEL_NEUTRINO_MAPPINGS_FILE", value_name = "FILE")]
    pub(super) neutrino_mappings_file: Option<PathBuf>,
}

impl NeutrinoArgs {
    /// 返回启用的监听端口，供网关预留。
    pub(super) fn reserved_endpoints(&self) -> Result<Vec<(&'static str, Option<SocketAddr>)>> {
        if !self.neutrino_enabled {
            return Ok(Vec::new());
        }
        let config = self.config()?;
        Ok(vec![
            ("中微子明文", config.plain_listen),
            ("中微子 TLS", config.tls_listen),
        ])
    }

    /// 校验证书配对并选择本代次监听地址。
    fn config(&self) -> Result<NeutrinoConfig> {
        let tls_listen = match (&self.neutrino_tls_cert, &self.neutrino_tls_key) {
            (Some(_), Some(_)) => Some(self.neutrino_tls_listen.unwrap_or(DEFAULT_TLS_LISTEN)),
            (None, None) if self.neutrino_tls_listen.is_none() => None,
            _ => bail!("中微子 TLS 需要同时配置证书链和私钥"),
        };
        let config = NeutrinoConfig {
            enabled: true,
            plain_listen: Some(self.neutrino_plain_listen),
            tls_listen,
            max_frame_length: DEFAULT_MAX_FRAME_LENGTH,
        };
        config.validate()?;
        Ok(config)
    }
}

/// 已绑定的两个入口共用本代次的连接与字节预算。
pub(super) struct NeutrinoListener(Option<EnabledListener>);

/// 已启用的监听器及其本代次配置。
struct EnabledListener {
    plain: Option<TcpListener>,
    tls: Option<(TcpListener, TlsAcceptor)>,
    runtime: Arc<NeutrinoRuntime>,
    authenticator: Arc<StaticAuthenticator>,
    mappings: NeutrinoMappings,
}

impl NeutrinoListener {
    /// 加载独立的 TLS 材料与认证配置，绑定本代次的监听套接字。
    pub(super) async fn bind(args: NeutrinoArgs, db: Arc<Database>) -> Result<Self> {
        if !args.neutrino_enabled {
            return Ok(Self(None));
        }
        let config = args.config()?;
        let runtime = Arc::new(NeutrinoRuntime::new(config.max_frame_length)?);
        let auth_file = args
            .neutrino_auth_file
            .context("启用中微子入口需要配置凭据文件")?;
        let authenticator = Arc::new(StaticAuthenticator::from_file(&auth_file, db)?);
        let mappings = match args.neutrino_mappings_file {
            Some(path) => NeutrinoMappings::from_file(path)?,
            None => NeutrinoMappings::default(),
        };
        let tls = match (
            config.tls_listen,
            args.neutrino_tls_cert,
            args.neutrino_tls_key,
        ) {
            (Some(_), Some(cert), Some(key)) => Some(tls::load(&cert, &key).await?),
            _ => None,
        };
        let NeutrinoListeners {
            plain,
            tls: tls_listener,
        } = NeutrinoListeners::bind(&config).await?;
        tracing::info!(
            plain = ?config.plain_listen,
            tls = ?config.tls_listen,
            "中微子兼容入口已启用"
        );
        Ok(Self(Some(EnabledListener {
            plain,
            tls: tls_listener.zip(tls),
            runtime,
            authenticator,
            mappings,
        })))
    }

    /// 接受连接并进行独立协议处理。丢弃运行任务会停止监听并取消尚未结束的接入任务。
    pub(super) async fn run(self, state: Arc<State>, native: Arc<NativeIngress>) -> Result<()> {
        let Self(Some(listener)) = self else {
            return pending().await;
        };
        let handler = Arc::new(NeutrinoBusiness::new(state, native, listener.mappings));
        let mut tasks = JoinSet::new();
        loop {
            // 先收完已结束的任务，在两个监听都忙时仍及时释放任务记录。
            while let Some(result) = tasks.try_join_next() {
                log_task_exit(result);
            }
            let (stream, peer, tls) = tokio::select! {
                accepted = accept(listener.plain.as_ref()) => {
                    let (stream, peer) = accepted.context("接受中微子明文连接")?;
                    (stream, peer, None)
                }
                accepted = accept_tls(listener.tls.as_ref()) => accepted?,
                Some(result) = tasks.join_next() => {
                    log_task_exit(result);
                    continue;
                }
            };
            // 握手开始前就占用共享名额，随后由协议流持有到连接关闭。
            let Some(permit) = listener.runtime.try_acquire_connection() else {
                tracing::debug!(%peer, "中微子连接达到并发上限");
                continue;
            };
            let runtime = listener.runtime.clone();
            let authenticator = listener.authenticator.clone();
            let handler = handler.clone();
            tasks.spawn(async move {
                let result = match tls {
                    Some(acceptor) => match tls::handshake(acceptor, stream).await {
                        Ok(stream) => {
                            runtime
                                .serve_connection(
                                    stream,
                                    peer,
                                    permit,
                                    authenticator.as_ref(),
                                    handler.as_ref(),
                                )
                                .await
                        }
                        Err(error) => Err(error),
                    },
                    None => {
                        runtime
                            .serve_connection(
                                stream,
                                peer,
                                permit,
                                authenticator.as_ref(),
                                handler.as_ref(),
                            )
                            .await
                    }
                };
                if let Err(error) = result {
                    tracing::debug!(%peer, %error, "中微子客户端连接已结束");
                }
            });
        }
    }
}

/// 等待已启用的监听器接入新连接。Tokio 的接入等待可取消。
async fn accept(listener: Option<&TcpListener>) -> std::io::Result<(TcpStream, SocketAddr)> {
    match listener {
        Some(listener) => listener.accept().await,
        None => pending().await,
    }
}

/// 从 TLS 入口接受新连接并取得对应的握手配置。
async fn accept_tls(
    listener: Option<&(TcpListener, TlsAcceptor)>,
) -> Result<(TcpStream, SocketAddr, Option<TlsAcceptor>)> {
    let Some((listener, acceptor)) = listener else {
        return pending().await;
    };
    let (stream, peer) = listener.accept().await.context("接受中微子 TLS 连接")?;
    Ok((stream, peer, Some(acceptor.clone())))
}

/// 记录接入任务异常退出，单连接失败由任务自身处理。
fn log_task_exit(result: Result<(), tokio::task::JoinError>) {
    if let Err(error) = result {
        tracing::error!(%error, "中微子连接任务异常退出");
    }
}
