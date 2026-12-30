//! 客户端 DDNS 公网地址探测器，所有请求通过 HTTPS 并限制响应大小。

use anyhow::{Context, Result, ensure};
use axum::body::Body;
use http_body_util::BodyExt;
use hyper::{Request, Uri, body::Incoming, client::conn::http1, header::HOST};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{collections::HashMap, net::IpAddr, sync::Arc, time::Duration};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tunnel_protocol::{
    Request as ControlRequest,
    ddns::{AddressFamily, Assignment},
};
use tunnel_transport::DialConfig;

const MAX_RESPONSE: usize = 4096;

/// 按服务端下发的周期调度公网地址探测。
#[derive(Default)]
pub struct Scheduler {
    due: HashMap<uuid::Uuid, tokio::time::Instant>,
}

impl Scheduler {
    pub fn replace(&mut self, assignments: &[Assignment]) {
        let now = tokio::time::Instant::now();
        let ids = assignments
            .iter()
            .map(|assignment| assignment.task_id)
            .collect::<std::collections::HashSet<_>>();
        self.due.retain(|id, _| ids.contains(id));
        for assignment in assignments {
            self.due.entry(assignment.task_id).or_insert(now);
        }
    }

    pub async fn observe_due(
        &mut self,
        assignments: &mut [Assignment],
        dial: &DialConfig,
        now_unix: i64,
    ) -> Vec<ControlRequest> {
        let now = tokio::time::Instant::now();
        let mut reports = Vec::new();
        for assignment in assignments {
            if self
                .due
                .get(&assignment.task_id)
                .is_some_and(|due| *due > now)
            {
                continue;
            }
            let Ok(address) = probe(assignment, dial).await else {
                self.due.insert(
                    assignment.task_id,
                    now + Duration::from_secs(u64::from(assignment.interval_secs.max(30))),
                );
                continue;
            };
            let family = match address {
                IpAddr::V4(_) => AddressFamily::Ipv4,
                IpAddr::V6(_) => AddressFamily::Ipv6,
            };
            if family != assignment.family {
                self.due.insert(
                    assignment.task_id,
                    now + Duration::from_secs(u64::from(assignment.interval_secs.max(30))),
                );
                continue;
            }
            assignment.sequence = assignment.sequence.saturating_add(1);
            reports.push(ControlRequest::DdnsObservation {
                task_id: assignment.task_id,
                observed_address: address.to_string(),
                family,
                observed_at: now_unix,
                sequence: assignment.sequence,
                config_revision: assignment.revision,
            });
            self.due.insert(
                assignment.task_id,
                now + Duration::from_secs(u64::from(assignment.interval_secs.max(30))),
            );
        }
        reports
    }
}

async fn probe(assignment: &Assignment, dial: &DialConfig) -> Result<IpAddr> {
    let expected_is_ipv4 = matches!(assignment.family, AddressFamily::Ipv4);
    let mut last_error = None;
    for url in &assignment.urls {
        match probe_url(url, dial).await {
            Ok(address) if address.is_ipv4() == expected_is_ipv4 => return Ok(address),
            Ok(address) => {
                last_error = Some(anyhow::anyhow!(
                    "DDNS 探测地址族不匹配：期望 {}，得到 {}",
                    if expected_is_ipv4 { "IPv4" } else { "IPv6" },
                    address
                ));
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("DDNS 没有配置探测源")))
}

async fn probe_url(url: &str, dial: &DialConfig) -> Result<IpAddr> {
    tunnel_ddns::validate_probe_url(url)?;
    let uri: Uri = url.parse().context("DDNS 探测地址无效")?;
    ensure!(uri.scheme_str() == Some("https"), "DDNS 探测必须使用 HTTPS");
    let authority = uri
        .authority()
        .context("DDNS 探测地址缺少主机")?
        .as_str()
        .to_owned();
    let host = uri
        .authority()
        .expect("已校验 DDNS 探测地址包含主机")
        .host()
        .to_owned();
    let port = uri
        .authority()
        .expect("已校验 DDNS 探测地址包含主机")
        .port_u16()
        .unwrap_or(443);
    let tcp = timeout(
        Duration::from_secs(10),
        dial.connect_public_tcp(host.as_str(), port),
    )
    .await??;
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let name = ServerName::try_from(host).context("DDNS 探测主机名无效")?;
    let tls = timeout(Duration::from_secs(10), connector.connect(name, tcp)).await??;
    let (mut sender, driver) = http1::handshake(TokioIo::new(tls)).await?;
    let _driver = tokio::spawn(driver);
    let request = Request::builder()
        .method("GET")
        .uri(uri)
        .header(HOST, authority)
        .body(Body::empty())?;
    let response: hyper::Response<Incoming> =
        timeout(Duration::from_secs(10), sender.send_request(request)).await??;
    ensure!(response.status().is_success(), "DDNS 探测源返回 HTTP 错误");
    let collected = response.into_body().collect().await?;
    let bytes = collected.to_bytes();
    ensure!(bytes.len() <= MAX_RESPONSE, "DDNS 探测响应过大");
    parse_probe_address(&bytes)
}

/// 解析公网探测接口返回的纯文本、JSON 字段和带说明文字的地址。
fn parse_probe_address(bytes: &[u8]) -> Result<IpAddr> {
    let text = std::str::from_utf8(bytes)?.trim();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
        for key in ["address", "ip", "public_ip", "query", "query_text"] {
            if let Some(value) = value.get(key).and_then(|item| item.as_str())
                && let Some(address) = extract_ip(value)
            {
                return Ok(address);
            }
        }
    }
    extract_ip(text).ok_or_else(|| anyhow::anyhow!("DDNS 探测响应不包含公网 IP"))
}

/// 从纯文本或带前缀、后缀的响应中提取第一个合法 IP 地址。
fn extract_ip(text: &str) -> Option<IpAddr> {
    text.split(|character: char| {
        !character.is_ascii_hexdigit() && character != '.' && character != ':'
    })
    .filter(|candidate| !candidate.is_empty())
    .find_map(|candidate| candidate.parse::<IpAddr>().ok())
}
