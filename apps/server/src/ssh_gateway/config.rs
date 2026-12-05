//! SSH 主机密钥和反向监听归属的配置读取与校验

use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use serde::Deserialize;
use zeroize::Zeroizing;

const MAX_CONFIG_BYTES: u64 = 256 * 1024;
const MAX_KEY_BYTES: u64 = 16 * 1024;
const MAX_USERS: usize = 256;
const MAX_USER_KEYS: usize = 16;
const MAX_USER_LISTENERS: usize = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayFile {
    host_key: PathBuf,
    users: Vec<UserFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserFile {
    username: String,
    public_keys: Vec<String>,
    listen: Vec<SocketAddr>,
}

/// 校验完成的公钥和监听集合
pub(super) struct UserConfig {
    pub(super) endpoints: HashSet<SocketAddr>,
    pub(super) keys: HashSet<[u8; 32]>,
}

pub(super) type UsersConfig = HashMap<String, UserConfig>;

fn read_file(path: &Path, limit: u64, private: bool, bytes: &mut Vec<u8>) -> Result<()> {
    let meta =
        std::fs::metadata(path).with_context(|| format!("读取文件属性 {}", path.display()))?;
    ensure!(meta.is_file(), "SSH 配置或密钥必须来自普通文件");
    let file = File::open(path).with_context(|| format!("打开文件 {}", path.display()))?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "SSH 配置或密钥必须来自普通文件");
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "SSH 主机私钥必须禁止组与其他用户访问"
        );
    }
    #[cfg(not(unix))]
    let _ = private;
    file.take(limit + 1).read_to_end(bytes)?;
    ensure!(bytes.len() as u64 <= limit, "SSH 配置或密钥超过大小限制");
    Ok(())
}

/// 以有界方式读取本地 SSH 授权策略文件
pub(super) fn read_policy_file(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    read_file(path, MAX_CONFIG_BYTES, false, &mut bytes)?;
    Ok(bytes)
}

/// 解析本地授权策略并验证主机密钥、用户和监听冲突
pub(super) fn parse(
    path: &Path,
    bind: SocketAddr,
    bytes: &[u8],
) -> Result<(PrivateKey, UsersConfig)> {
    let file: GatewayFile = tunnel_config::decode(path, bytes).context("解析 SSH 网关授权配置")?;
    ensure!(
        file.users.len() <= MAX_USERS,
        "SSH 网关最多配置 {MAX_USERS} 个授权身份"
    );
    ensure!(
        file.host_key.file_name().is_some(),
        "需要显式配置 SSH 主机私钥"
    );
    let key_path = path
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .join(file.host_key);
    let key = read_host_key(&key_path)?;

    let mut users = HashMap::with_capacity(file.users.len());
    let mut assigned = HashSet::new();
    let mut fingerprints = HashSet::new();
    for user in file.users {
        let (name, user) = validate_user(user)?;
        for key in &user.keys {
            ensure!(fingerprints.insert(*key), "同一 SSH 公钥不能跨身份授权");
        }
        for endpoint in &user.endpoints {
            ensure!(
                !conflicts(*endpoint, bind),
                "反向监听 {endpoint} 与 SSH 网关入口冲突"
            );
            ensure!(
                assigned.insert(*endpoint),
                "反向监听 {endpoint} 必须唯一归属一个 SSH 身份"
            );
        }
        ensure!(users.insert(name, user).is_none(), "SSH 身份名称重复");
    }
    for endpoint in &assigned {
        let wildcard =
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), endpoint.port());
        ensure!(
            !endpoint.is_ipv4() || endpoint.ip().is_unspecified() || !assigned.contains(&wildcard),
            "反向监听 {endpoint} 与同端口的通配地址冲突"
        );
    }
    Ok((key, users))
}

/// 读取 SSH 主机私钥，并传播解析或文件错误
pub(super) fn read_host_key(path: &Path) -> Result<PrivateKey> {
    let mut key_bytes = Zeroizing::new(Vec::new());
    read_file(path, MAX_KEY_BYTES, true, &mut key_bytes)?;
    let key = PrivateKey::from_openssh(key_bytes.as_slice()).context("读取 OpenSSH 主机私钥")?;
    ensure!(
        key.algorithm() == Algorithm::Ed25519 && !key.is_encrypted(),
        "SSH 主机私钥须为无口令 Ed25519 OpenSSH 密钥"
    );
    Ok(key)
}

/// 将平台下发的 SSH 用户授权转换为运行时策略
pub(super) fn managed_user(public_key: &str, endpoints: HashSet<SocketAddr>) -> Result<UserConfig> {
    let key = PublicKey::from_openssh(public_key).context("解析平台 SSH 公钥")?;
    let key = key
        .key_data()
        .ed25519()
        .context("平台 SSH 公钥须为 Ed25519")?;
    Ok(UserConfig {
        endpoints,
        keys: HashSet::from([key.0]),
    })
}

fn validate_user(file: UserFile) -> Result<(String, UserConfig)> {
    ensure!(
        (1..=64).contains(&file.username.len())
            && file
                .username
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')),
        "SSH 身份名称应为 1 至 64 位字母、数字、下划线、连字符或小数点"
    );
    ensure!(
        (1..=MAX_USER_KEYS).contains(&file.public_keys.len()),
        "SSH 身份 [{}] 必须配置 1 至 {MAX_USER_KEYS} 把公钥",
        file.username
    );
    ensure!(
        file.listen.len() <= MAX_USER_LISTENERS,
        "SSH 身份 [{}] 最多配置 {MAX_USER_LISTENERS} 个反向监听",
        file.username
    );
    let mut keys = HashSet::new();
    for input in file.public_keys {
        let key = PublicKey::from_openssh(input.trim()).context("解析 SSH 用户公钥")?;
        let key = key
            .key_data()
            .ed25519()
            .context("SSH 用户公钥须为 Ed25519")?;
        ensure!(
            keys.insert(key.0),
            "SSH 身份 [{}] 重复配置公钥",
            file.username
        );
    }
    let mut endpoints = HashSet::new();
    for endpoint in file.listen {
        ensure!(valid_endpoint(endpoint), "非法反向监听地址 {endpoint}");
        ensure!(endpoints.insert(endpoint), "重复的反向监听地址 {endpoint}");
    }
    Ok((file.username, UserConfig { endpoints, keys }))
}

/// 判断同一传输入口的绑定地址是否发生冲突
pub(super) fn conflicts(left: SocketAddr, right: SocketAddr) -> bool {
    left.port() == right.port()
        && (left.ip() == right.ip()
            || (left.is_ipv4() == right.is_ipv4()
                && (left.ip().is_unspecified() || right.ip().is_unspecified()))
            || (right.is_ipv6() && right.ip().is_unspecified()))
}

/// 检查授权目标地址是否符合 SSH TCP 转发约束
pub(super) fn valid_endpoint(endpoint: SocketAddr) -> bool {
    endpoint.port() != 0
        && match endpoint {
            SocketAddr::V4(addr) => !addr.ip().is_multicast() && !addr.ip().is_broadcast(),
            SocketAddr::V6(addr) => {
                !addr.ip().is_unspecified()
                    && !addr.ip().is_multicast()
                    && addr.ip().to_ipv4_mapped().is_none()
                    && addr.scope_id() == 0
            }
        }
}

/// 只接受数值地址以及语义固定的 OpenSSH 回环和通配别名
pub(super) fn requested_endpoint(address: &str, port: u32) -> Option<SocketAddr> {
    let port = u16::try_from(port).ok()?;
    let ip = match address {
        "localhost" => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        "" | "*" => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        _ => address.parse::<IpAddr>().ok()?,
    };
    let endpoint = SocketAddr::new(ip, port);
    valid_endpoint(endpoint).then_some(endpoint)
}
