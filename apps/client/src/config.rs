//! 有界读取客户端启动配置，文件只提供命令行默认值。

use super::{Cli, Command};
use anyhow::{Context, Result, ensure};
use clap::{ArgMatches, CommandFactory, parser::ValueSource};
use serde::{Deserialize, Deserializer};
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

const MAX_CONFIG_FILES: usize = 32;
const MAX_INCLUDE_DEPTH: usize = 8;

macro_rules! settings {
    ($($(#[$meta:meta])* $field:ident: $value:ty),+ $(,)?) => {
        /// 启动文件中可充当命令行默认值的客户端配置
        #[derive(Default, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub(super) struct Settings {
            #[serde(default)]
            includes: Vec<PathBuf>,
            $( $(#[$meta])* #[serde(default, deserialize_with = "present")] $field: Option<$value>,)+
        }

        impl Settings {
            fn merge(&mut self, from: Self) -> Result<()> {
                $(
                    if let Some(value) = from.$field {
                        ensure!(self.$field.is_none(), "配置键重复声明 {}", stringify!($field));
                        self.$field = Some(value);
                    }
                )+
                Ok(())
            }
        }
    };
}

settings! {
    #[serde(alias = "server_endpoint")]
    tunnel_server_endpoint: String,
    endpoint: String,
    mqtt: super::forward::MqttOptions,
    control_heartbeat_secs: u16,
    root: PathBuf,
    certificate: PathBuf,
    certificate_key: PathBuf,
    tunnel_ca: PathBuf,
    web_ca: PathBuf,
    data_path: PathBuf,
    log_level: String,
    log_path: PathBuf,
    client_key: String,
    #[serde(alias = "server_web_endpoint")]
    tunnel_server_web_endpoint: String,
    web_endpoint: String,
    source_ip: IpAddr,
    dns_server: SocketAddr,
    upstream_proxy: String,
    upstream_proxy_file: PathBuf,
    use_environment_proxy: bool,
    #[serde(alias = "server_relay_endpoint")]
    tunnel_server_relay_endpoint: String,
    relay_endpoint: String,
    #[serde(alias = "server_relay_endpoints")]
    tunnel_server_relay_endpoints: Vec<String>,
    relay_endpoints: Vec<String>,
    relay_pool_size: u8,
    relay_multiplex: bool,
    relay_compression: bool,
    relay_dial_timeout_ms: u32,
    relay_pool_idle_ms: u16,
    relay_pool_refill_ms: u16,
    relay_yamux_max_streams: u8,
    relay_tcp_keepalive_secs: u16,
    relay_quic_idle_timeout_secs: u16,
    relay_quic_keepalive_secs: u16,
    relay_kcp_mtu: u16,
    relay_kcp_idle_timeout_secs: u16,
}

/// 解除可由启动文件提供的命令行必填项，合并后再校验
pub(super) fn command() -> clap::Command {
    let startup_arg = |arg| tunnel_config::startup_arg(arg, "TUNNEL_CLIENT_");
    Cli::command()
        .mut_args(|arg| startup_arg(arg).global(true))
        .mut_subcommand("run", |run| run.mut_args(startup_arg))
        .mut_subcommand("verify", |verify| verify.mut_args(startup_arg))
}

// 出现的键必须声明具体值，避免 null 被当作省略值绕过跨文件重复检查
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// 读取完整启动文件，文件不存在时交由调用端决定是否使用默认设置
pub(super) fn load(path: &Path) -> Result<Settings> {
    let mut result = Settings::default();
    read(path, 0, &mut HashSet::new(), &mut result)?;
    ensure!(
        result.upstream_proxy.is_none() || result.upstream_proxy_file.is_none(),
        "配置文件只能选择一种上行代理来源"
    );
    Ok(result)
}

fn read(
    path: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    result: &mut Settings,
) -> Result<()> {
    ensure!(depth <= MAX_INCLUDE_DEPTH, "配置文件包含层数超限");
    ensure!(visited.len() < MAX_CONFIG_FILES, "配置文件数量超限");
    let path = path
        .canonicalize()
        .with_context(|| format!("无法找到启动配置 {}", path.display()))?;
    ensure!(
        visited.insert(path.clone()),
        "配置文件重复包含或形成循环 {}",
        path.display()
    );
    let mut settings: Settings = tunnel_config::read(&path)?;
    let parent = path.parent().context("配置文件缺少父目录")?;
    for include in settings.includes.drain(..) {
        read(&parent.join(include), depth + 1, visited, result)?;
    }
    for value in [
        &mut settings.root,
        &mut settings.certificate,
        &mut settings.certificate_key,
        &mut settings.tunnel_ca,
        &mut settings.web_ca,
        &mut settings.data_path,
        &mut settings.upstream_proxy_file,
        &mut settings.log_path,
    ]
    .into_iter()
    .flatten()
    {
        *value = parent.join(&*value);
    }
    if let Some(mqtt) = &mut settings.mqtt {
        mqtt.resolve_paths(parent);
    }
    result
        .merge(settings)
        .with_context(|| format!("合并启动配置 {}", path.display()))
}

impl Settings {
    /// 保留显式命令行参数和环境变量，仅用启动文件填充其余字段
    pub(super) fn apply(self, cli: &mut Cli, matches: &ArgMatches) -> Result<()> {
        macro_rules! option {
            ($target:expr, $matches:expr, $field:ident) => {
                if let Some(value) = self.$field
                    && !explicit($matches, stringify!($field))
                {
                    $target = Some(value);
                }
            };
        }
        macro_rules! value {
            ($target:expr, $matches:expr, $field:ident) => {
                if let Some(value) = self.$field
                    && !explicit($matches, stringify!($field))
                {
                    $target = value;
                }
            };
        }
        let endpoint = choose_alias(
            self.tunnel_server_endpoint,
            self.endpoint,
            "tunnel_server_endpoint 和 endpoint",
        )?;
        if !explicit(matches, "server_endpoint") && !explicit(matches, "legacy_endpoint") {
            cli.server_endpoint = endpoint;
        }
        cli.mqtt = self.mqtt;
        value!(cli.control_heartbeat_secs, matches, control_heartbeat_secs);
        ensure!(
            tunnel_protocol::control_auth::valid_heartbeat_secs(cli.control_heartbeat_secs),
            "控制心跳间隔须为 1 至 300 秒"
        );
        cli.log
            .apply_config(self.log_level.as_deref(), self.log_path)
            .map_err(anyhow::Error::msg)?;
        option!(cli.root, matches, root);
        option!(cli.certificate, matches, certificate);
        option!(cli.certificate_key, matches, certificate_key);
        option!(cli.tunnel_ca, matches, tunnel_ca);
        option!(cli.web_ca, matches, web_ca);
        option!(cli.data_path, matches, data_path);
        option!(cli.client_key, matches, client_key);
        let web_endpoint = choose_alias(
            self.tunnel_server_web_endpoint,
            self.web_endpoint,
            "tunnel_server_web_endpoint 和 web_endpoint",
        )?;
        if !explicit(matches, "server_web_endpoint") && !explicit(matches, "legacy_web_endpoint") {
            cli.server_web_endpoint = web_endpoint;
        }
        option!(cli.source_ip, matches, source_ip);
        option!(cli.dns_server, matches, dns_server);
        if !explicit(matches, "upstream_proxy") && !explicit(matches, "upstream_proxy_file") {
            cli.upstream_proxy = self.upstream_proxy;
            cli.upstream_proxy_file = self.upstream_proxy_file;
        }
        value!(cli.use_environment_proxy, matches, use_environment_proxy);
        let relay = match &mut cli.command {
            Command::Run(relay) | Command::Verify(relay) => relay,
            Command::Status | Command::Reload | Command::Stop => {
                return Ok(());
            }
        };
        let sub = matches.subcommand().context("缺少客户端命令")?.1;
        let relay_endpoint = choose_alias(
            self.tunnel_server_relay_endpoint,
            self.relay_endpoint,
            "tunnel_server_relay_endpoint 和 relay_endpoint",
        )?;
        if !explicit(sub, "server_relay_endpoint") && !explicit(sub, "legacy_relay_endpoint") {
            relay.server_relay_endpoint = relay_endpoint;
        }
        let relay_endpoints = choose_vec_alias(
            self.tunnel_server_relay_endpoints,
            self.relay_endpoints,
            "tunnel_server_relay_endpoints 和 relay_endpoints",
        )?;
        if !explicit(sub, "server_relay_endpoints") && !explicit(sub, "legacy_relay_endpoints") {
            relay.server_relay_endpoints = relay_endpoints;
        }
        value!(relay.relay_pool_size, sub, relay_pool_size);
        value!(relay.relay_multiplex, sub, relay_multiplex);
        value!(relay.relay_compression, sub, relay_compression);
        value!(
            relay.relay_tuning.relay_dial_timeout_ms,
            sub,
            relay_dial_timeout_ms
        );
        value!(
            relay.relay_tuning.relay_pool_idle_ms,
            sub,
            relay_pool_idle_ms
        );
        value!(
            relay.relay_tuning.relay_pool_refill_ms,
            sub,
            relay_pool_refill_ms
        );
        value!(
            relay.relay_tuning.relay_yamux_max_streams,
            sub,
            relay_yamux_max_streams
        );
        value!(
            relay.relay_tuning.relay_tcp_keepalive_secs,
            sub,
            relay_tcp_keepalive_secs
        );
        value!(
            relay.relay_tuning.relay_quic_idle_timeout_secs,
            sub,
            relay_quic_idle_timeout_secs
        );
        option!(
            relay.relay_tuning.relay_quic_keepalive_secs,
            sub,
            relay_quic_keepalive_secs
        );
        value!(relay.relay_tuning.relay_kcp_mtu, sub, relay_kcp_mtu);
        value!(
            relay.relay_tuning.relay_kcp_idle_timeout_secs,
            sub,
            relay_kcp_idle_timeout_secs
        );
        Ok(())
    }
}

pub(crate) fn choose_alias<T>(
    primary: Option<T>,
    legacy: Option<T>,
    label: &str,
) -> Result<Option<T>> {
    ensure!(primary.is_none() || legacy.is_none(), "{label}不能同时配置");
    Ok(primary.or(legacy))
}

pub(crate) fn choose_vec_alias<T>(
    primary: Option<Vec<T>>,
    legacy: Option<Vec<T>>,
    label: &str,
) -> Result<Vec<T>> {
    ensure!(primary.is_none() || legacy.is_none(), "{label}不能同时配置");
    Ok(primary.or(legacy).unwrap_or_default())
}

/// 合并新旧服务端控制端点，并执行统一的地址规范化。
pub(crate) fn control_endpoint_alias(
    primary: Option<&str>,
    legacy: Option<&str>,
) -> Result<String> {
    let endpoint = choose_alias(primary, legacy, "服务端端点")?.context("请设置服务端端点")?;
    super::endpoints::control_endpoint(endpoint)
}

/// 合并新旧领证端点。未配置时从控制端点推导默认的 9650/UDP 地址。
pub(crate) fn web_endpoint_alias(
    primary: Option<&str>,
    legacy: Option<&str>,
    control: &str,
) -> Result<String> {
    let endpoint = choose_alias(primary, legacy, "服务端领证地址")?;
    match endpoint {
        Some(endpoint) => super::identity::normalize_web_endpoint(endpoint),
        None => super::endpoints::web_endpoint(control),
    }
}

fn explicit(matches: &ArgMatches, key: &str) -> bool {
    matches!(
        matches.value_source(key),
        Some(ValueSource::CommandLine | ValueSource::EnvVariable)
    )
}

/// 仅在显式指定一种身份来源时清除另一来源的文件默认值
pub(super) fn select_identity_source(cli: &mut Cli, matches: &ArgMatches) {
    if cli.root.is_none() {
        return;
    }
    let priority = |key| match matches.value_source(key) {
        Some(ValueSource::CommandLine) => 2,
        Some(ValueSource::EnvVariable) => 1,
        _ => 0,
    };
    let deployment = [
        ("certificate", &cli.certificate),
        ("certificate_key", &cli.certificate_key),
        ("tunnel_ca", &cli.tunnel_ca),
    ];
    if deployment
        .into_iter()
        .any(|(name, path)| path.is_some() && priority(name) >= priority("root"))
    {
        cli.root = None;
    }
}
