//! 通过选定代理执行 GeoX 下载或连通性检测，备用链逐项重试并校验下载内容

use super::model::{Check, Quality, Report, Row, now};
use super::store::Endpoint;
use super::{DownloadProxies, transport};
use anyhow::{Result, anyhow, bail, ensure};
use std::{future::Future, net::IpAddr, pin::Pin, time::Duration};
use tokio::time::{Instant, timeout};
use tunnel_geox::{GeoSnapshot, ValidateDownload};
use uuid::Uuid;

const GEODATA_PROBE: &str =
    "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat";
const ASN_PROBE: &str =
    "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb";
const CHECK_TIMEOUT: Duration = Duration::from_secs(8);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);
const RELEASE_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(8);
const RELEASE_TOTAL_TIMEOUT: Duration = Duration::from_secs(60);

impl tunnel_geox::Fetcher for DownloadProxies {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
        proxy_id: Option<&'a str>,
        maximum_bytes: usize,
        validate: ValidateDownload,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>> {
        Box::pin(async move {
            ensure!(maximum_bytes != 0, "GeoX 下载大小上限无效");
            match proxy_id {
                Some(id) => {
                    let id = Uuid::parse_str(id).map_err(|_| anyhow!("代理编号无效"))?;
                    self.fetch_chain(url, id, maximum_bytes, validate).await
                }
                None => download(url, None, maximum_bytes, validate).await,
            }
        })
    }
}

impl DownloadProxies {
    /// 先直连，再按系统代理配置顺序逐个尝试，成功后立即停止。
    pub(super) async fn fetch_with_fallback(
        &self,
        url: &str,
        maximum: usize,
        validate: ValidateDownload,
    ) -> Result<Vec<u8>> {
        let started = Instant::now();
        tracing::info!(url, "更新服务开始直连探测");
        if let Ok(bytes) = release_download(url, None, maximum, validate).await {
            tracing::info!(url, "更新服务直连成功");
            return Ok(bytes);
        }
        let rows = self.snapshot().await.rows;
        for row in rows {
            if started.elapsed() >= RELEASE_TOTAL_TIMEOUT {
                break;
            }
            if !row.config.active(now()) {
                continue;
            }
            let name = row.config.name.clone();
            let endpoint = match self.decrypt(&row) {
                Ok(endpoint) => endpoint,
                Err(error) => {
                    tracing::info!(proxy = %name, %error, "更新服务代理凭据无法解密，跳过");
                    continue;
                }
            };
            tracing::info!(proxy = %name, "更新服务开始使用代理探测");
            if let Ok(bytes) = release_download(url, Some(&endpoint), maximum, validate).await {
                tracing::info!(proxy = %name, "更新服务代理连接成功");
                return Ok(bytes);
            }
        }
        bail!("无法访问 GitHub，请检查和配置代理后重试")
    }

    async fn fetch_chain(
        &self,
        url: &str,
        id: Uuid,
        maximum: usize,
        validate: ValidateDownload,
    ) -> Result<Vec<u8>> {
        for row in self.chain(id).await? {
            // 连接失败或数据校验失败时，都继续尝试下一条备用代理。
            if let Ok(endpoint) = self.decrypt(&row)
                && let Ok(bytes) = download(url, Some(&endpoint), maximum, validate).await
            {
                return Ok(bytes);
            }
        }
        bail!("所选代理和备用代理均未完成下载")
    }

    /// 并行探测内置数据源和代理出口，待写入的报告绑定检测前的配置
    pub(super) async fn run_check(
        &self,
        endpoint: Endpoint,
        geo: GeoSnapshot,
        quality: bool,
    ) -> Result<Row> {
        let started_at = now();
        let geoip = check("GeoIP 数据源", GEODATA_PROBE, &endpoint);
        let asn = async {
            if quality {
                Some(check("ASN 数据源", ASN_PROBE, &endpoint).await)
            } else {
                None
            }
        };
        let (geoip, asn, (exit, exit_ip)) = tokio::join!(geoip, asn, check_exit_ip(&endpoint));
        let quality = asn.as_ref().map(|asn| grade(&geoip, asn));
        let mut checks = vec![geoip];
        checks.extend(asn);
        checks.push(exit);
        let country_code = exit_ip.and_then(|address| geo.country_code(address).map(str::to_owned));
        let report = Report {
            tested_at: started_at,
            checks,
            exit_ip,
            country_code,
            quality,
        };
        self.save_report(endpoint.row, report).await
    }
}

async fn release_download(
    url: &str,
    endpoint: Option<&Endpoint>,
    maximum: usize,
    validate: ValidateDownload,
) -> Result<Vec<u8>> {
    timeout(
        RELEASE_ATTEMPT_TIMEOUT,
        download(url, endpoint, maximum, validate),
    )
    .await
    .map_err(|_| anyhow!("更新服务连接超时"))?
}

async fn download(
    url: &str,
    endpoint: Option<&Endpoint>,
    maximum: usize,
    validate: ValidateDownload,
) -> Result<Vec<u8>> {
    let bytes = timeout(DOWNLOAD_TIMEOUT, transport::get(url, endpoint, maximum))
        .await
        .map_err(|_| anyhow!("GeoX 下载超时"))??;
    tokio::task::spawn_blocking(move || {
        validate(&bytes)?;
        Ok(bytes)
    })
    .await?
}

async fn check(name: &'static str, url: &'static str, endpoint: &Endpoint) -> Check {
    let (check, _) = measure(name, transport::check(url, endpoint)).await;
    check
}

async fn check_exit_ip(endpoint: &Endpoint) -> (Check, Option<IpAddr>) {
    let (check, address) = measure("出口公网 IP", transport::exit_ip(endpoint)).await;
    (check, address)
}

async fn measure<T>(
    name: &'static str,
    operation: impl Future<Output = Result<T>>,
) -> (Check, Option<T>) {
    let start = Instant::now();
    // 单项探测有独立超时，仅在连接成功时记录毫秒耗时
    let (result, message) = match timeout(CHECK_TIMEOUT, operation).await {
        Ok(Ok(result)) => (Some(result), "连接正常"),
        Ok(Err(_)) => (None, "代理无法完成连接，请检查代理地址、认证和网络"),
        Err(_) => (None, "代理连接超时"),
    };
    let ok = result.is_some();
    let check = Check {
        name: name.to_owned(),
        ok,
        latency_ms: ok.then(|| u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)),
        message: message.to_owned(),
    };
    (check, result)
}

fn grade(geoip: &Check, asn: &Check) -> Quality {
    match (geoip.latency_ms, asn.latency_ms) {
        (None, _) => Quality::Unavailable,
        (Some(first), Some(second)) => match first.max(second) {
            0..=500 => Quality::Excellent,
            501..=1000 => Quality::Good,
            1001..=2000 => Quality::Fair,
            _ => Quality::Poor,
        },
        (Some(_), None) => Quality::Poor,
    }
}
