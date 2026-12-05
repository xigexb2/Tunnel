//! 单命令拨号参数和代理认证文件读取

use crate::Cli;
use anyhow::{Context, Result, ensure};
use tokio::{fs::File, io::AsyncReadExt};
use tunnel_device_identity::{DialConfig, UpstreamProxy};

const MAX_PROXY_FILE_BYTES: u64 = 2050;

/// 合并拨号参数并读取代理身份凭据，向调用端返回文件读取或校验失败
pub async fn load(cli: &Cli) -> Result<DialConfig> {
    let upstream_proxy = if let Some(path) = &cli.upstream_proxy_file {
        ensure!(
            tokio::fs::metadata(path).await?.is_file(),
            "上行代理配置必须是普通文件"
        );
        let file = File::open(path).await.context("打开上行代理配置文件")?;
        ensure!(
            file.metadata().await?.is_file(),
            "上行代理配置必须是普通文件"
        );
        let mut data = Vec::new();
        file.take(MAX_PROXY_FILE_BYTES + 1)
            .read_to_end(&mut data)
            .await?;
        ensure!(
            data.len() as u64 <= MAX_PROXY_FILE_BYTES,
            "上行代理配置文件过大"
        );
        let file = std::str::from_utf8(&data).context("上行代理配置文件必须使用 UTF-8")?;
        Some(file.trim_end_matches(['\r', '\n']).parse()?)
    } else if let Some(url) = &cli.upstream_proxy {
        let proxy: UpstreamProxy = url.parse()?;
        ensure!(
            !proxy.has_credentials(),
            "请通过 --upstream-proxy-file 读取代理认证配置"
        );
        Some(proxy)
    } else {
        None
    };
    let config = DialConfig {
        source_ip: cli.source_ip,
        dns_server: cli.dns_server,
        upstream_proxy,
        use_environment_proxy: cli.use_environment_proxy,
    };
    config.validate()?;
    Ok(config)
}
