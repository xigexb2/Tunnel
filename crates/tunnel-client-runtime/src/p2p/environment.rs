//! 在客户端控制服务启动时集中校验 XTCP 的进程环境变量。

use anyhow::{Context, Result, bail, ensure};
use std::{
    env,
    net::{IpAddr, SocketAddr},
};

const STUN_SERVER: &str = "TUNNEL_CLIENT_P2P_STUN_SERVER";
const STUN_SERVER_LEGACY: &str = "TUNNEL_P2P_STUN_SERVER";
const ASSISTED_ADDRESS: &str = "TUNNEL_CLIENT_P2P_ASSISTED_ADDRESS";
const ASSISTED_ADDRESS_LEGACY: &str = "TUNNEL_P2P_ASSISTED_ADDRESS";
const PREWARM: &str = "TUNNEL_CLIENT_XTCP_PREWARM";
const PREWARM_LEGACY: &str = "TUNNEL_XTCP_PREWARM";
const MAX_STUN_BYTES: usize = 512;
const MAX_STUN_SERVERS: usize = 4;

/// 校验客户端进程启动时可选的 XTCP 环境变量。
///
/// 这些变量会被多个惰性探测任务读取。启动时一次性拒绝无效值，避免
/// 任务启动后静默忽略配置，也避免各个探测路径产生不一致的校验规则。
pub(crate) fn validate() -> Result<()> {
    validate_aliases()?;
    if let Some((name, value)) = selected(STUN_SERVER, STUN_SERVER_LEGACY)? {
        validate_stun_servers(name, &value)?;
    }
    if let Some((name, value)) = selected(ASSISTED_ADDRESS, ASSISTED_ADDRESS_LEGACY)? {
        validate_assisted_address(name, &value)?;
    }
    if let Some((name, value)) = selected(PREWARM, PREWARM_LEGACY)? {
        ensure!(
            matches!(value.as_str(), "0" | "1"),
            "{name} 只能设置为 0 或 1"
        );
    }
    Ok(())
}

/// 无论是否启用 XTCP，都拒绝同一进程同时配置新旧变量。
pub(crate) fn validate_aliases() -> Result<()> {
    let _ = selected(STUN_SERVER, STUN_SERVER_LEGACY)?;
    let _ = selected(ASSISTED_ADDRESS, ASSISTED_ADDRESS_LEGACY)?;
    let _ = selected(PREWARM, PREWARM_LEGACY)?;
    Ok(())
}

/// 返回 STUN 配置的 canonical 或兼容值，两个变量同时存在时返回空值。
pub(crate) fn stun_servers() -> Option<String> {
    selected(STUN_SERVER, STUN_SERVER_LEGACY)
        .ok()
        .flatten()
        .map(|(_, value)| value)
}

/// 返回显式辅助地址的原始值，详细格式由启动校验保证。
pub(crate) fn assisted_address() -> Option<String> {
    selected(ASSISTED_ADDRESS, ASSISTED_ADDRESS_LEGACY)
        .ok()
        .flatten()
        .map(|(_, value)| value)
}

/// 返回是否启用 XTCP 预热，未设置或设置为 0 时关闭。
pub(crate) fn prewarm_enabled() -> bool {
    selected(PREWARM, PREWARM_LEGACY)
        .ok()
        .flatten()
        .is_some_and(|(_, value)| value == "1")
}

fn selected(
    canonical: &'static str,
    legacy: &'static str,
) -> Result<Option<(&'static str, String)>> {
    let canonical_value = read(canonical)?;
    let legacy_value = read(legacy)?;
    ensure!(
        canonical_value.is_none() || legacy_value.is_none(),
        "{canonical} 与 {legacy} 不能同时设置"
    );
    Ok(canonical_value
        .map(|value| (canonical, value))
        .or_else(|| legacy_value.map(|value| (legacy, value))))
}

fn read(name: &str) -> Result<Option<String>> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => {
            bail!("{name} 必须是 UTF-8 文本")
        }
    }
}

fn validate_stun_servers(name: &str, value: &str) -> Result<()> {
    ensure!(!value.is_empty(), "{name} 不能为空");
    ensure!(
        value.len() <= MAX_STUN_BYTES,
        "{name} 长度不能超过 {MAX_STUN_BYTES} 字节"
    );
    let mut count = 0;
    for (index, item) in value.split(',').enumerate() {
        let item = item.trim();
        ensure!(!item.is_empty(), "{name} 第 {} 项不能为空", index + 1);
        validate_host_port(item).with_context(|| format!("{name} 第 {} 项无效", index + 1))?;
        count += 1;
    }
    ensure!(
        (1..=MAX_STUN_SERVERS).contains(&count),
        "{name} 至少需要一项且最多支持 {MAX_STUN_SERVERS} 项"
    );
    Ok(())
}

fn validate_host_port(value: &str) -> Result<()> {
    ensure!(
        !value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control()),
        "地址不能包含空白或控制字符"
    );
    if let Ok(address) = value.parse::<SocketAddr>() {
        ensure!(address.port() != 0, "端口不能为 0");
        return Ok(());
    }

    let (host, port) = if value.starts_with('[') {
        let end = value.find(']').context("IPv6 地址缺少右方括号")?;
        let host = &value[1..end];
        let suffix = value.get(end + 1..).context("IPv6 地址格式无效")?;
        ensure!(suffix.starts_with(':'), "地址必须包含端口");
        (host, &suffix[1..])
    } else {
        let (host, port) = value
            .rsplit_once(':')
            .context("地址必须使用 host:port 格式")?;
        ensure!(!host.contains(':'), "IPv6 地址必须使用方括号包裹");
        (host, port)
    };
    ensure!(!host.is_empty(), "主机不能为空");
    let port = port.parse::<u16>().context("端口必须是 1 至 65535")?;
    ensure!(port != 0, "端口不能为 0");
    validate_host(host)
}

fn validate_host(host: &str) -> Result<()> {
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    ensure!(host.len() <= 253, "主机名长度不能超过 253 字节");
    ensure!(
        !host.starts_with('.') && !host.ends_with('.'),
        "主机名格式无效"
    );
    for label in host.split('.') {
        ensure!(!label.is_empty() && label.len() <= 63, "主机名标签长度无效");
        ensure!(
            label
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-'),
            "主机名只能包含 ASCII 字母、数字和连字符"
        );
        ensure!(
            !label.starts_with('-') && !label.ends_with('-'),
            "主机名标签不能以连字符开头或结尾"
        );
    }
    Ok(())
}

fn validate_assisted_address(name: &str, value: &str) -> Result<()> {
    let address = value
        .parse::<IpAddr>()
        .with_context(|| format!("{name} 必须是 IP 地址"))?;
    ensure!(
        tunnel_protocol::p2p::usable_alternate(SocketAddr::new(address, 1024)),
        "{name} 必须是可跨主机使用的单播地址"
    );
    Ok(())
}
