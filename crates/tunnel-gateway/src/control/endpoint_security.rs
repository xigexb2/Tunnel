//! 从当前账号的域名材料、WAF 与分层安全组生成端点入口安全配置。

use anyhow::{Context, Result, ensure};
use tunnel_protocol::endpoint_ingress::{IngressWafPolicy, Kind, RouteSecurity};
use tunnel_session::State;
use tunnel_storage::PublicRoute;

pub(super) async fn route_security(
    state: &State,
    route: &PublicRoute,
    endpoint: &str,
    kind: Kind,
) -> Result<Option<RouteSecurity>> {
    let needs_certificate = matches!(
        kind,
        Kind::Tls | Kind::Https | Kind::Wss | Kind::Http3 | Kind::Quic
    );
    let certificate = if needs_certificate {
        let mut names = tunnel_storage::public_host_candidates(&route.config.host);
        names.truncate(2);
        let domains = state.db.public_domain_candidates(&names).await?;
        let exact = domains
            .iter()
            .find(|d| d.host == route.config.host && d.owner == route.owner)
            .context("入口域名不属于当前账号")?;
        let domain = domains
            .iter()
            .find(|d| d.host == exact.host && d.certificate.is_some())
            .or_else(|| {
                domains
                    .iter()
                    .find(|d| d.owner == route.owner && d.certificate.is_some())
            })
            .context("入口域名没有有效的业务证书")?;
        let certificate = domain
            .certificate
            .as_ref()
            .with_context(|| format!("公网域名未配置证书: {}", route.config.host))?;
        ensure!(
            certificate.expires_at > tunnel_pki::now(),
            "公网业务证书已过期"
        );
        let material = state
            .db
            .domain_certificate_material(&domain.host, &domain.owner, &certificate.fingerprint)
            .await?
            .with_context(|| format!("公网域名证书材料不可用: {}", route.config.host))?;
        let cipher = state
            .domain_key_cipher
            .as_ref()
            .context("服务端未配置公网证书私钥解密密钥")?
            .clone();
        let owner = domain.owner.clone();
        let host = domain.host.clone();
        let fingerprint = certificate.fingerprint.clone();
        let certificate_pem = material.certificate_pem.clone();
        let sealed_key = material.sealed_key;
        let key = tokio::task::spawn_blocking(move || {
            let key = cipher.open_domain_key(&owner, &host, &fingerprint, &sealed_key)?;
            String::from_utf8(key.to_vec()).context("公网证书私钥不是 UTF-8")
        })
        .await??;
        Some((certificate_pem, key))
    } else {
        None
    };
    let waf_policy = if matches!(
        kind,
        Kind::Http | Kind::Https | Kind::Http3 | Kind::Ws | Kind::Wss
    ) {
        let catalog = state
            .waf_catalog
            .read()
            .map_err(|_| anyhow::anyhow!("读取入口 WAF 策略失败"))?;
        catalog
            .route_seclang_with_endpoint(
                &route.config.provider,
                &route.id,
                endpoint,
                route.config.waf_enabled,
            )
            .map(|seclang| IngressWafPolicy {
                seclang,
                detect_only: catalog.mode == tunnel_waf::WafMode::Detect,
                max_header_bytes: catalog.limits.max_header_bytes,
                max_body_bytes: catalog.limits.max_body_bytes,
                request_timeout_ms: catalog.limits.request_timeout_ms,
            })
    } else {
        None
    };
    let security_rules = state
        .db
        .endpoint_ingress_security_rules(
            &route.owner,
            &route.config.provider,
            endpoint,
            &route.runtime_path(),
        )
        .await?;
    if certificate.is_none() && waf_policy.is_none() && security_rules.is_empty() {
        return Ok(None);
    }
    Ok(Some(RouteSecurity {
        certificate_pem: certificate.as_ref().map(|(cert, _)| cert.clone()),
        private_key_pem: certificate.map(|(_, key)| key),
        waf_policy,
        security_rules,
    }))
}
