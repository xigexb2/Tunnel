//! 按扩展名解析有大小限制的客户端配置文件

use super::MAX_CONFIG_BYTES;
use anyhow::{Context, Result, bail, ensure};
use serde::de::DeserializeOwned;
use std::path::Path;
use tokio::{fs::File, io::AsyncReadExt};

pub(super) async fn parse<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let file = File::open(path)
        .await
        .with_context(|| format!("无法读取配置文件 {}", path.display()))?;
    ensure!(file.metadata().await?.is_file(), "配置必须为普通文件");
    let mut buffer = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut buffer)
        .await?;
    ensure!(
        buffer.len() as u64 <= MAX_CONFIG_BYTES,
        "单个配置文件超过 256 KiB"
    );
    let body = std::str::from_utf8(&buffer).context("配置文件必须使用 UTF-8")?;
    match path.extension().and_then(|ext| ext.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("json") => {
            serde_json::from_str(body).map_err(|err| {
                anyhow::anyhow!(
                    "JSON 配置格式无效，{}:{}:{}",
                    path.display(),
                    err.line(),
                    err.column()
                )
            })
        }
        Some(ext) if ext.eq_ignore_ascii_case("toml") => {
            toml::from_str(body).map_err(|err: toml::de::Error| {
                let offset = err.span().map_or(0, |span| span.start.min(body.len()));
                let line = body.as_bytes()[..offset]
                    .iter()
                    .filter(|&&b| b == b'\n')
                    .count()
                    + 1;
                anyhow::anyhow!("TOML 配置格式无效，{} 第 {line} 行", path.display())
            })
        }
        _ => bail!("配置文件扩展名必须为 .json 或 .toml"),
    }
}
