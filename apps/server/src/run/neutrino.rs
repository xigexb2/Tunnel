//! 中微子 Proxy 2.0.3 明文 TCP 与 TLS 接入，由网关代次持有。

#[path = "neutrino_tls/material.rs"]
mod tls;

use anyhow::{Context, Result, bail};
use std::{future::pending, net::SocketAddr, sync::Arc};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tunnel_gateway::{
    NativeIngress,
    neutrino::{
        DEFAULT_MAX_FRAME_LENGTH, DEFAULT_TLS_LISTEN, NeutrinoBusiness, NeutrinoConfig,
        NeutrinoCredentials, NeutrinoListeners, NeutrinoMappings, NeutrinoRuntime,
        StaticAuthenticator,
    },
};
use tunnel_management::compat_clients::NeutrinoSettings;
use tunnel_session::State;
use tunnel_storage::Database;

/// 已验证的中微子代次配置。
pub(super) struct NeutrinoArgs(Option<Prepared>);

struct Prepared {
    config: NeutrinoConfig,
    tls: Option<TlsAcceptor>,
    credentials: NeutrinoCredentials,
    mappings: NeutrinoMappings,
}

impl NeutrinoArgs {
    /// 返回启用的监听端口，供网关预留。
    pub(super) fn reserved_endpoints(&self) -> Vec<(&'static str, Option<SocketAddr>)> {
        let Some(Prepared { config, .. }) = &self.0 else {
            return Vec::new();
        };
        vec![
            ("中微子明文", config.plain_listen),
            ("中微子 TLS", config.tls_listen),
        ]
    }
}

impl TryFrom<&NeutrinoSettings> for NeutrinoArgs {
    type Error = anyhow::Error;

    /// 校验管理端设置并准备监听代次所需的内存材料。
    fn try_from(settings: &NeutrinoSettings) -> Result<Self> {
        let (tls_listen, tls) = match (&settings.tls_cert_pem, &settings.tls_key_pem) {
            (Some(cert), Some(key)) => (
                Some(settings.tls_listen.unwrap_or(DEFAULT_TLS_LISTEN)),
                Some(tls::from_pem(cert, key)?),
            ),
            (None, None) if settings.tls_listen.is_none() => (None, None),
            _ => bail!("中微子 TLS 需要同时配置证书链和私钥"),
        };
        let config = NeutrinoConfig {
            enabled: settings.enabled,
            plain_listen: Some(settings.plain_listen),
            tls_listen,
            max_frame_length: DEFAULT_MAX_FRAME_LENGTH,
        };
        config.validate()?;
        let credentials = settings
            .credentials
            .as_deref()
            .map(|records| {
                NeutrinoCredentials::from_records(records.iter().map(|record| {
                    (
                        record.license_key.as_str(),
                        record.client_id.as_str(),
                        record.provider_id.as_str(),
                    )
                }))
            })
            .transpose()?;
        let mappings = NeutrinoMappings::try_from(settings.mappings.as_slice())?;
        if !settings.enabled {
            return Ok(Self(None));
        }
        Ok(Self(Some(Prepared {
            config,
            tls,
            credentials: credentials.context("启用中微子入口需要配置凭据")?,
            mappings,
        })))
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
    /// 使用已验证的 TLS 材料与认证配置，绑定本代次的监听套接字。
    pub(super) async fn bind(args: NeutrinoArgs, db: Arc<Database>) -> Result<Self> {
        let Some(Prepared {
            config,
            tls,
            credentials,
            mappings,
        }) = args.0
        else {
            return Ok(Self(None));
        };
        let runtime = Arc::new(NeutrinoRuntime::new(config.max_frame_length)?);
        let authenticator = Arc::new(StaticAuthenticator::new(credentials, db));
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

    /// 接受连接。关闭监听后等待业务任务释放连接和端口租约。
    pub(super) async fn run(
        self,
        state: Arc<State>,
        native: Arc<NativeIngress>,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let Self(Some(EnabledListener {
            plain,
            tls,
            runtime,
            authenticator,
            mappings,
        })) = self
        else {
            shutdown.cancelled().await;
            return Ok(());
        };
        let handler = Arc::new(NeutrinoBusiness::new(state, native, mappings));
        let mut tasks = JoinSet::new();
        let result = loop {
            // 先收完已结束的任务，在两个监听都忙时仍及时释放任务记录。
            while let Some(result) = tasks.try_join_next() {
                log_task_exit(result);
            }
            let (stream, peer, tls) = tokio::select! {
                () = shutdown.cancelled() => break Ok(()),
                accepted = accept(plain.as_ref()) => match accepted {
                    Ok((stream, peer)) => (stream, peer, None),
                    Err(error) => break Err(error).context("接受中微子明文连接"),
                },
                accepted = accept_tls(tls.as_ref()) => match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => break Err(error),
                },
                Some(result) = tasks.join_next() => {
                    log_task_exit(result);
                    continue;
                }
            };
            // 握手开始前就占用共享名额，随后由协议流持有到连接关闭。
            let Some(permit) = runtime.try_acquire_connection() else {
                tracing::debug!(%peer, "中微子连接达到并发上限");
                continue;
            };
            let runtime = runtime.clone();
            let authenticator = authenticator.clone();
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
        };
        drop(plain);
        drop(tls);
        tasks.shutdown().await;
        result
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
