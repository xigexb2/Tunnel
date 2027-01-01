//! 生成认证上线时上报的公开设备运行信息。

use std::env;
use tunnel_protocol::device_profile::DeviceProfile;

const MAX_HOSTNAME_BYTES: usize = 256;

pub(super) async fn local() -> DeviceProfile {
    local_with_role(None).await
}

/// 生成设备公开资料，并可声明受限的运行角色。
pub async fn local_with_role(role: Option<&str>) -> DeviceProfile {
    let mut profile = DeviceProfile::default();
    profile.metadata.extend([
        (
            "client_version".to_owned(),
            env!("CARGO_PKG_VERSION").to_owned(),
        ),
        ("os".to_owned(), env::consts::OS.to_owned()),
        ("arch".to_owned(), env::consts::ARCH.to_owned()),
    ]);
    let hostname = match env::var("COMPUTERNAME").or_else(|_| env::var("HOSTNAME")) {
        Ok(name) => Some(name),
        Err(_) => system_hostname().await,
    };
    if let Some(hostname) = hostname.as_deref().map(str::trim)
        && !hostname.is_empty()
        && hostname.len() <= MAX_HOSTNAME_BYTES
        && !hostname.chars().any(char::is_control)
    {
        profile
            .metadata
            .insert("hostname".to_owned(), hostname.to_owned());
    }
    if let Some(role) = role {
        profile.metadata.insert(
            tunnel_protocol::device_profile::ROLE_METADATA_KEY.to_owned(),
            role.to_owned(),
        );
    }
    profile
}

#[cfg(unix)]
async fn system_hostname() -> Option<String> {
    use tokio::io::AsyncReadExt;

    // 主机名只读取常量长度，容许文件末尾单个换行。
    let file = tokio::fs::File::open("/etc/hostname").await.ok()?;
    let mut name = String::new();
    let bytes = file
        .take(MAX_HOSTNAME_BYTES as u64 + 2)
        .read_to_string(&mut name)
        .await
        .ok()?;
    (bytes <= MAX_HOSTNAME_BYTES + 1).then_some(name)
}

#[cfg(not(unix))]
async fn system_hostname() -> Option<String> {
    None
}
