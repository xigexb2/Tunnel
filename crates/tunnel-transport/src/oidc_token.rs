//! 在每次设备接入时重新读取短期令牌，允许凭据进程原子更新文件

use anyhow::{Context, Result, ensure};
use tokio::{fs::File, io::AsyncReadExt};
use tokio_tungstenite::tungstenite::http::HeaderValue;
use zeroize::Zeroizing;

mod endpoint;

const MAX_JWT_BYTES: u64 = 4096;

pub(super) async fn load() -> Result<Option<HeaderValue>> {
    load_with_endpoint(true).await
}

pub(super) async fn load_with_endpoint(allow_endpoint: bool) -> Result<Option<HeaderValue>> {
    let file = std::env::var_os("TUNNEL_OIDC_TOKEN_FILE");
    let client = std::env::var_os("TUNNEL_OIDC_CLIENT_FILE");
    ensure!(
        file.is_none() || client.is_none(),
        "OIDC 只接受一种客户端凭据来源"
    );
    if let Some(client) = client {
        ensure!(allow_endpoint, "MQTT 接入只支持从本地文件读取 OIDC 令牌");
        return endpoint::access(client.into()).await.map(Some);
    }
    let Some(path) = file else {
        return Ok(None);
    };
    let mut bytes = Zeroizing::new(Vec::new());
    let file = File::open(path).await.context("打开 OIDC 令牌文件")?;
    file.take(MAX_JWT_BYTES + 3).read_to_end(&mut bytes).await?;
    ensure!(
        bytes.len() as u64 <= MAX_JWT_BYTES + 2,
        "OIDC 令牌文件长度无效"
    );
    let token = std::str::from_utf8(&bytes)?.trim_end_matches(['\r', '\n']);
    header(token).map(Some)
}

fn header(token: &str) -> Result<HeaderValue> {
    ensure!(
        (1..=MAX_JWT_BYTES).contains(&(token.len() as u64)),
        "OIDC 令牌长度无效"
    );
    ensure!(
        token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')),
        "OIDC 令牌格式无效"
    );
    let mut header = HeaderValue::from_str(token).context("OIDC 令牌无法编码为请求头")?;
    header.set_sensitive(true);
    Ok(header)
}
