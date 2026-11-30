//! 有界读取客户端启动配置，文件只提供命令行默认值。

use super::{Cli, Command};
use anyhow::{Context, Result, ensure};
use clap::{ArgMatches, parser::ValueSource};
use serde::{Deserialize, Deserializer};
use std::{
    collections::HashSet,
    fs::File,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

const MAX_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_CONFIG_FILES: usize = 32;
const MAX_INCLUDE_DEPTH: usize = 8;

macro_rules! settings {
    ($($field:ident: $value:ty),+ $(,)?) => {
        #[derive(Default, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub(super) struct Settings {
            #[serde(default)]
            includes: Vec<PathBuf>,
            $(#[serde(default, deserialize_with = "present")] $field: Option<$value>,)+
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
    endpoint: String,
    root: PathBuf,
    identity: PathBuf,
    transport_token_file: PathBuf,
    source_ip: IpAddr,
    dns_server: SocketAddr,
    upstream_proxy: String,
    upstream_proxy_file: PathBuf,
    use_environment_proxy: bool,
    relay_endpoint: String,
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

// 出现的键必须声明具体值，避免 null 被当作省略值绕过跨文件重复检查
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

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
    ensure!(path.is_file(), "启动配置必须是普通文件");
    let file = File::open(&path).with_context(|| format!("无法打开启动配置 {}", path.display()))?;
    ensure!(file.metadata()?.is_file(), "启动配置必须是普通文件");
    let mut content = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut content)?;
    ensure!(
        content.len() as u64 <= MAX_CONFIG_BYTES,
        "单份配置文件超过 64 KiB"
    );
    ensure!(
        content
            .iter()
            .copied()
            .find(|byte| !byte.is_ascii_whitespace())
            == Some(b'{'),
        "启动配置必须是 JSON 对象 {}",
        path.display()
    );
    // JSON 解析错误只报告位置，避免回显用户误填的口令或代理地址。
    let mut settings: Settings = serde_json::from_slice(&content).map_err(|error| {
        anyhow::anyhow!(
            "启动配置字段或 JSON 格式无效，文件 {}，第 {} 行第 {} 列",
            path.display(),
            error.line(),
            error.column()
        )
    })?;
    let parent = path.parent().context("配置文件缺少父目录")?;
    for include in settings.includes.drain(..) {
        read(&parent.join(include), depth + 1, visited, result)?;
    }
    for value in [
        &mut settings.root,
        &mut settings.identity,
        &mut settings.transport_token_file,
        &mut settings.upstream_proxy_file,
    ]
    .into_iter()
    .flatten()
    {
        *value = parent.join(&*value);
    }
    result
        .merge(settings)
        .with_context(|| format!("合并启动配置 {}", path.display()))
}

impl Settings {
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
        option!(cli.endpoint, matches, endpoint);
        option!(cli.root, matches, root);
        option!(cli.identity, matches, identity);
        option!(cli.transport_token_file, matches, transport_token_file);
        option!(cli.source_ip, matches, source_ip);
        option!(cli.dns_server, matches, dns_server);
        if !explicit(matches, "upstream_proxy") && !explicit(matches, "upstream_proxy_file") {
            cli.upstream_proxy = self.upstream_proxy;
            cli.upstream_proxy_file = self.upstream_proxy_file;
        }
        value!(cli.use_environment_proxy, matches, use_environment_proxy);
        let relay = match &mut cli.command {
            Command::Run(relay) | Command::Verify(relay) => relay,
            // 报名可与运行共用同一份配置，报名过程只使用身份和连接参数。
            Command::Enroll { .. } | Command::Status | Command::Reload | Command::Stop => {
                return Ok(());
            }
        };
        let sub = matches.subcommand().context("缺少客户端命令")?.1;
        option!(relay.relay_endpoint, sub, relay_endpoint);
        value!(relay.relay_endpoints, sub, relay_endpoints);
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

fn explicit(matches: &ArgMatches, key: &str) -> bool {
    matches.value_source(key) == Some(ValueSource::CommandLine)
}
