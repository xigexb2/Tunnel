//! 客户端工作中继参数及其解析逻辑。

use anyhow::{Result, ensure};
use clap::Args;
use tunnel_client_runtime as forward;
use tunnel_device_identity::Config;

use crate::{config, endpoints, relay_args};

/// 服务端工作中继及连接池配置。
#[derive(Args)]
pub(crate) struct RelayConfig {
    /// 服务端工作中继地址，可写主机或主机:端口，省略协议时自动选择可用协议。
    #[arg(long = "relay-endpoint", env = "TUNNEL_SERVER_RELAY_ENDPOINT")]
    pub(crate) server_relay_endpoint: Option<String>,
    /// 兼容 v0.0.6 的旧中继地址变量。
    #[arg(
        long = "client-relay-endpoint",
        env = "TUNNEL_CLIENT_RELAY_ENDPOINT",
        hide = true
    )]
    pub(crate) legacy_relay_endpoint: Option<String>,
    /// 可选的显式服务端中继覆盖地址。通常只需配置一个 tunnel_server_relay_endpoint。
    #[arg(
        long = "relay-alternate-endpoint",
        env = "TUNNEL_SERVER_RELAY_ENDPOINTS",
        value_delimiter = ','
    )]
    pub(crate) server_relay_endpoints: Vec<String>,
    /// 兼容 v0.0.6 的旧额外中继变量。
    #[arg(
        long = "client-relay-alternate-endpoint",
        env = "TUNNEL_CLIENT_RELAY_ENDPOINTS",
        value_delimiter = ',',
        hide = true
    )]
    pub(crate) legacy_relay_endpoints: Vec<String>,
    /// 默认中继预热工作流数（0–8）。设置为 2 以上时，QUIC 和 Yamux 在多条连接间分配工作流。
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=i64::from(forward::MAX_RELAY_POOL_SIZE)))]
    pub(crate) relay_pool_size: u8,
    #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value_t = false)]
    pub(crate) relay_multiplex: bool,
    #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value_t = false)]
    pub(crate) relay_compression: bool,
    #[command(flatten)]
    pub(crate) relay_tuning: relay_args::ClientTuningArgs,
}

impl RelayConfig {
    pub(crate) fn resolve(
        self,
        config: &Config,
        mqtt: bool,
    ) -> Result<Option<forward::RelayOptions>> {
        if mqtt {
            ensure!(
                self.server_relay_endpoint.is_none()
                    && self.legacy_relay_endpoint.is_none()
                    && self.server_relay_endpoints.is_empty()
                    && self.legacy_relay_endpoints.is_empty()
                    && self.relay_pool_size == 0
                    && !self.relay_multiplex
                    && !self.relay_compression,
                "MQTT 接入不能同时配置直连中继"
            );
            return Ok(None);
        }
        ensure!(
            self.relay_pool_size <= forward::MAX_RELAY_POOL_SIZE,
            "中继连接池不能超过 {} 条",
            forward::MAX_RELAY_POOL_SIZE
        );
        let tuning: forward::RelayClientTuning = self.relay_tuning.into();
        tuning.validate()?;
        let relay_endpoint = config::choose_alias(
            self.server_relay_endpoint,
            self.legacy_relay_endpoint,
            "服务端中继地址",
        )?;
        let relay_endpoints = config::choose_vec_alias(
            (!self.server_relay_endpoints.is_empty()).then_some(self.server_relay_endpoints),
            (!self.legacy_relay_endpoints.is_empty()).then_some(self.legacy_relay_endpoints),
            "服务端额外中继地址",
        )?;
        let endpoints = endpoints::resolve_relay_endpoints(
            &config.dial,
            &config.endpoint,
            None,
            relay_endpoint,
            relay_endpoints,
        )?;
        ensure!(
            endpoints.is_some()
                || (self.relay_pool_size == 0 && !self.relay_multiplex && !self.relay_compression),
            "中继连接池、复用和压缩需要配置中继地址"
        );
        Ok(endpoints.map(|endpoints| forward::RelayOptions {
            endpoint: endpoints.primary,
            additional_endpoints: endpoints.additional,
            automatic_fallback: endpoints.automatic_fallback,
            pool_size: self.relay_pool_size,
            tuning,
            features: forward::RelayFeatures {
                multiplex: self.relay_multiplex,
                compression: self.relay_compression,
            },
        }))
    }
}
