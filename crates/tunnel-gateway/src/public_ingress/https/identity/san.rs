//! 分别核对手动上传证书的域名覆盖关系与自动签发订单的完整域名集合。
//!
//! 创建时间：2026-12-15T18:17:24+08:00
//! 版本：0.0.3
//! 作者：xigexb

use anyhow::{Context, Result, ensure};
use rustls::{
    client::verify_server_name,
    pki_types::{CertificateDer, ServerName},
    server::ParsedCertificate,
};
use std::collections::HashSet;
use tunnel_storage::normalize_public_domain;
use x509_parser::extensions::GeneralName;

pub(super) fn validate(
    leaf: &CertificateDer<'_>,
    names: &[GeneralName<'_>],
    host: &str,
    additional: Option<&[String]>,
) -> Result<()> {
    ensure!(
        names
            .iter()
            .any(|name| matches!(name, GeneralName::DNSName(_))),
        "HTTPS 证书必须包含业务域名"
    );
    if let Some(additional) = additional {
        validate_order(names, host, additional)?;
    }
    if host.starts_with("*.") {
        ensure!(
            names
                .iter()
                .any(|name| matches!(name, GeneralName::DNSName(value)
                if value.eq_ignore_ascii_case(host))),
            "HTTPS 证书不覆盖该通配域名"
        );
    } else {
        let name = ServerName::try_from(host).context("HTTPS 证书域名无效")?;
        let leaf = ParsedCertificate::try_from(leaf)?;
        verify_server_name(&leaf, &name).context("HTTPS 证书不覆盖该域名")?;
    }
    Ok(())
}

fn validate_order(names: &[GeneralName<'_>], host: &str, additional: &[String]) -> Result<()> {
    ensure!(
        names.len() == additional.len() + 1,
        "ACME 订单和证书域名数量不同"
    );
    let mut expected = HashSet::with_capacity(names.len());
    for domain in std::iter::once(host).chain(additional.iter().map(String::as_str)) {
        ensure!(
            expected.insert(normalize_public_domain(domain)?),
            "ACME 订单域名重复"
        );
    }
    // 订单中的通配域名必须原样签发，不能借助通配匹配扩展本次授权范围。
    for name in names {
        let GeneralName::DNSName(domain) = name else {
            anyhow::bail!("ACME 证书包含未申请的非 DNS 标识");
        };
        ensure!(
            expected.remove(&domain.to_ascii_lowercase()),
            "ACME 证书域名重复或不在订单内"
        );
    }
    ensure!(expected.is_empty(), "ACME 证书缺少订单域名");
    Ok(())
}
