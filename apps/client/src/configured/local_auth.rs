//! 本地管理入口的回环与令牌校验

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, path::Path};
use tokio::io::AsyncReadExt;

pub(super) fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token).into()
}

pub(super) fn validate_admin(address: SocketAddr) -> Result<()> {
    ensure!(
        address.ip().is_loopback() && address.port() != 0,
        "客户端管理入口仅允许非零回环端口"
    );
    Ok(())
}

pub(super) async fn read_token(path: &Path) -> Result<String> {
    let file = tokio::fs::File::open(path)
        .await
        .context("读取客户端管理令牌")?;
    ensure!(
        file.metadata().await?.is_file(),
        "客户端管理令牌必须存放在普通文件"
    );
    let mut token = String::new();
    file.take(513).read_to_string(&mut token).await?;
    ensure!(token.len() <= 512, "客户端管理令牌文件过长");
    let token = token.trim();
    ensure!(
        token.len() >= 32
            && token.len() <= 128
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "客户端管理令牌需要 32–128 个字母、数字、短横线或下划线"
    );
    Ok(token.to_owned())
}
