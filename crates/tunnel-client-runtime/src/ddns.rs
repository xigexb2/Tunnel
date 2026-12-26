//! 客户端 DDNS 公网地址探测器，所有请求通过 HTTPS 并限制响应大小。

use anyhow::{Context, Result, ensure};
use axum::body::Body;
use http_body_util::BodyExt;
use hyper::{Request, Uri, body::Incoming, client::conn::http1, header::HOST};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use serde_json::Value;
use std::{collections::HashMap, net::IpAddr, sync::Arc, time::Duration};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tunnel_ddns::{
    AddressFamily as DomainAddressFamily, DdnsProvider, DdnsProviderKind, DdnsRecordValue,
    DdnsTask, DdnsTaskState, ProviderCredentials, apply_update, build_provider,
};
use tunnel_protocol::{
    Request as ControlRequest,
    ddns::{AddressFamily, Assignment, ClientProvider},
};
use tunnel_transport::DialConfig;

const MAX_RESPONSE: usize = 4096;

/// 按服务端下发的周期调度公网地址探测。
#[derive(Default)]
pub struct Scheduler {
    due: HashMap<uuid::Uuid, tokio::time::Instant>,
    local: HashMap<uuid::Uuid, LocalState>,
}

#[derive(Default)]
struct LocalState {
    revision: i64,
    task: DdnsTaskState,
}

impl Scheduler {
    pub fn replace(&mut self, assignments: &[Assignment]) {
        let now = tokio::time::Instant::now();
        let ids = assignments
            .iter()
            .map(|assignment| assignment.task_id)
            .collect::<std::collections::HashSet<_>>();
        self.due.retain(|id, _| ids.contains(id));
        self.local.retain(|id, _| ids.contains(id));
        for assignment in assignments {
            let changed = self
                .local
                .get(&assignment.task_id)
                .is_some_and(|state| state.revision != assignment.revision);
            if changed {
                self.local.remove(&assignment.task_id);
            }
            self.local
                .entry(assignment.task_id)
                .or_insert_with(|| LocalState {
                    revision: assignment.revision,
                    ..LocalState::default()
                });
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
            if let Some(provider) = assignment
                .client_provider
                .clone()
                .filter(|provider| provider.takeover)
            {
                reports.push(self.update_client(assignment, &provider, address).await);
            }
            self.due.insert(
                assignment.task_id,
                now + Duration::from_secs(u64::from(assignment.interval_secs.max(30))),
            );
        }
        reports
    }

    async fn update_client(
        &mut self,
        assignment: &Assignment,
        provider_config: &ClientProvider,
        address: IpAddr,
    ) -> ControlRequest {
        let family = assignment.family;
        let state = self.local.entry(assignment.task_id).or_default();
        if state.revision != assignment.revision {
            state.revision = assignment.revision;
            state.task = DdnsTaskState::default();
        }
        if state.task.last_provider_record_id.is_none() {
            state.task.last_provider_record_id = provider_config.record_id.clone();
        }
        if state.task.last_written.is_none() {
            state.task.last_written = provider_config.last_written;
        }
        let result = update_client_record(assignment, provider_config, address, &state.task).await;
        match result {
            Ok(result) => {
                state.task.state = tunnel_ddns::DdnsState::Healthy;
                if let DdnsRecordValue::Address(address) = result.value {
                    state.task.last_written = Some(address.address);
                    state.task.server_record = Some(address.address);
                }
                state.task.last_provider_record_id = result.record_id.clone();
                state.task.last_success_at = Some(tunnel_pki::now());
                ControlRequest::DdnsClientUpdateResult {
                    task_id: assignment.task_id,
                    address: address.to_string(),
                    family,
                    record_id: result.record_id,
                    success: true,
                }
            }
            Err(error) => {
                state.task.state = tunnel_ddns::DdnsState::Backoff;
                state.task.failure_code = Some("client_update_failed".into());
                tracing::warn!(task = %assignment.task_id, %error, "客户端 DDNS 更新失败");
                ControlRequest::DdnsClientUpdateResult {
                    task_id: assignment.task_id,
                    address: address.to_string(),
                    family,
                    record_id: state.task.last_provider_record_id.clone(),
                    success: false,
                }
            }
        }
    }
}

async fn probe(assignment: &Assignment, dial: &DialConfig) -> Result<IpAddr> {
    for url in &assignment.urls {
        if let Ok(address) = probe_url(url, dial).await {
            return Ok(address);
        }
    }
    anyhow::bail!("DDNS 所有探测源均失败")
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
    let text = std::str::from_utf8(&bytes)?.trim();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
        if let Some(address) = value.get("address").and_then(|item| item.as_str()) {
            return Ok(address.parse()?);
        }
    }
    Ok(text.parse()?)
}

async fn update_client_record(
    assignment: &Assignment,
    provider_config: &ClientProvider,
    address: IpAddr,
    state: &DdnsTaskState,
) -> Result<tunnel_ddns::ProviderUpdateResult> {
    let provider = build_client_provider(provider_config)?;
    let task = DdnsTask {
        id: assignment.task_id,
        owner: "client".into(),
        client_id: uuid::Uuid::nil(),
        name: "client-ddns".into(),
        mode: tunnel_ddns::DdnsMode::ClientManaged,
        provider: provider_config.kind.clone(),
        credential_id: None,
        zone: provider_config.zone.clone(),
        record_name: provider_config.record_name.clone(),
        record_kind: tunnel_ddns::DdnsRecordType::A,
        record_type: domain_family(assignment.family),
        enabled: true,
        interval_secs: assignment.interval_secs,
        min_change_interval_secs: 0,
        confirm_samples: 1,
        revision: assignment.revision,
        probe_urls: assignment.urls.clone(),
        client_fallback: false,
        ttl: provider_config.ttl,
    };
    apply_update(
        provider.as_ref(),
        &task,
        state,
        DdnsRecordValue::Address(tunnel_ddns::normalize_address(
            &address.to_string(),
            task.record_type,
        )?),
        &provider_config.owner_marker,
    )
    .await
}

fn build_client_provider(config: &ClientProvider) -> Result<Box<dyn DdnsProvider>> {
    let credentials: Value =
        serde_json::from_str(&config.credentials).context("客户端 DNS 凭据格式无效")?;
    ensure!(credentials.is_object(), "客户端 DNS 凭据必须是 JSON 对象");
    let kind = DdnsProviderKind::parse(&config.kind)?;
    let required = |key: &str| -> Result<String> {
        credentials
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .with_context(|| format!("客户端 DNS 凭据缺少 {key}"))
    };
    let optional = |key: &str| {
        credentials
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    };
    match kind {
        DdnsProviderKind::AliDns => build_provider(ProviderCredentials::AliDns {
            endpoint: optional("endpoint").unwrap_or_else(|| "https://alidns.aliyuncs.com/".into()),
            access_key_id: required("access_key_id")?,
            access_key_secret: required("access_key_secret")?,
        }),
        DdnsProviderKind::Route53 => build_provider(ProviderCredentials::Route53 {
            endpoint: optional("endpoint")
                .unwrap_or_else(|| "https://route53.amazonaws.com".into()),
            hosted_zone_id: required("hosted_zone_id")?,
            access_key_id: required("access_key_id")?,
            secret_access_key: required("secret_access_key")?,
            region: optional("region").unwrap_or_else(|| "us-east-1".into()),
        }),
        DdnsProviderKind::CustomWebhook => build_provider(ProviderCredentials::Webhook {
            endpoint: required("endpoint")?,
            bearer_token: optional("bearer_token"),
        }),
        DdnsProviderKind::Cloudflare
        | DdnsProviderKind::DnsPod
        | DdnsProviderKind::Digitalocean
        | DdnsProviderKind::Linode
        | DdnsProviderKind::Vultr
        | DdnsProviderKind::Godaddyv3
        | DdnsProviderKind::Huaweicloud
        | DdnsProviderKind::Baiducloud
        | DdnsProviderKind::Dnsla
        | DdnsProviderKind::Gname
        | DdnsProviderKind::Porkbun
        | DdnsProviderKind::Vercel
        | DdnsProviderKind::Netlify
        | DdnsProviderKind::Gandiv5 => {
            anyhow::bail!("客户端 DNS 暂不支持该服务商")
        }
    }
}

fn domain_family(family: AddressFamily) -> DomainAddressFamily {
    match family {
        AddressFamily::Ipv4 => DomainAddressFamily::Ipv4,
        AddressFamily::Ipv6 => DomainAddressFamily::Ipv6,
    }
}
