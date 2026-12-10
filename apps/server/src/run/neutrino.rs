//! 中微子 Proxy 2.0.3 客户端兼容入口。
//!
//! 入口生命周期由网关代次持有。业务消息适配器接入前，未配置凭据的连接会收到
//! 认证错误，已认证连接会收到业务适配器未安装错误。

use anyhow::{Result, bail};
use clap::Args;
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tunnel_gateway::neutrino::{
    Authenticator, DEFAULT_MAX_FRAME_LENGTH, MessageHandler, NeutrinoConfig, NeutrinoIdentity,
    NeutrinoListeners, ProxyMessage, StaticAuthenticator, run_listener,
};

#[derive(Args, Clone)]
pub(super) struct NeutrinoArgs {
    /// 启用中微子 Proxy 2.0.3 客户端接入。
    #[arg(long, env = "TUNNEL_NEUTRINO_ENABLED")]
    pub(super) neutrino_enabled: bool,
    /// 中微子明文 TCP 入口，默认端口 9655。
    #[arg(long, default_value = "0.0.0.0:9655")]
    pub(super) neutrino_plain_listen: SocketAddr,
    /// 中微子 TLS TCP 入口，默认端口 9656。
    #[arg(long, default_value = "0.0.0.0:9656")]
    pub(super) neutrino_tls_listen: SocketAddr,
    /// 中微子凭据文件，每行格式为 license_key,client_id,provider_id。
    #[arg(long, env = "TUNNEL_NEUTRINO_AUTH_FILE", value_name = "FILE")]
    pub(super) neutrino_auth_file: Option<PathBuf>,
}

impl NeutrinoArgs {
    pub(super) fn reserved_endpoints(&self) -> Vec<(&'static str, Option<SocketAddr>)> {
        if self.neutrino_enabled {
            vec![
                ("中微子明文", Some(self.neutrino_plain_listen)),
                ("中微子 TLS", Some(self.neutrino_tls_listen)),
            ]
        } else {
            Vec::new()
        }
    }

    fn config(&self) -> NeutrinoConfig {
        NeutrinoConfig {
            enabled: self.neutrino_enabled,
            plain_listen: Some(self.neutrino_plain_listen),
            tls_listen: Some(self.neutrino_tls_listen),
            max_frame_length: DEFAULT_MAX_FRAME_LENGTH,
        }
    }
}

pub(super) struct NeutrinoListener {
    listeners: NeutrinoListeners,
    max_frame_length: usize,
    authenticator: Arc<dyn Authenticator>,
    handler: Arc<dyn MessageHandler>,
}

impl NeutrinoListener {
    pub(super) async fn bind(args: NeutrinoArgs) -> Result<Self> {
        let config = args.config();
        let listeners = NeutrinoListeners::bind(&config).await?;
        if !config.enabled {
            return Ok(Self {
                listeners,
                max_frame_length: config.max_frame_length,
                authenticator: Arc::new(reject_authentication),
                handler: Arc::new(reject_message),
            });
        }
        let authenticator = match args.neutrino_auth_file {
            Some(path) => {
                Arc::new(StaticAuthenticator::from_file(&path)?) as Arc<dyn Authenticator>
            }
            None => Arc::new(reject_authentication) as Arc<dyn Authenticator>,
        };
        let handler = Arc::new(reject_message) as Arc<dyn MessageHandler>;
        tracing::info!(
            plain = ?config.plain_listen,
            tls = ?config.tls_listen,
            "中微子兼容入口已启用"
        );
        Ok(Self {
            listeners,
            max_frame_length: config.max_frame_length,
            authenticator,
            handler,
        })
    }

    pub(super) async fn run(self) -> Result<()> {
        let NeutrinoListener {
            listeners,
            max_frame_length,
            authenticator,
            handler,
        } = self;
        let run = |listener| {
            run_listener(
                listener,
                max_frame_length,
                authenticator.clone(),
                handler.clone(),
            )
        };
        match (listeners.plain, listeners.tls) {
            (Some(plain), Some(tls)) => tokio::try_join!(run(plain), run(tls)).map(|_| ()),
            (Some(plain), None) => run(plain).await,
            (None, Some(tls)) => run(tls).await,
            (None, None) => std::future::pending().await,
        }
    }
}

async fn reject_authentication(
    _auth: tunnel_gateway::neutrino::NeutrinoAuth,
) -> Result<NeutrinoIdentity> {
    bail!("中微子凭据未配置")
}

async fn reject_message(
    _identity: NeutrinoIdentity,
    _message: ProxyMessage,
) -> Result<Vec<ProxyMessage>> {
    bail!("中微子业务映射适配器未安装")
}
