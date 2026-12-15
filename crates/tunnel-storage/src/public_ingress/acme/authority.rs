//! ACME 签发机构目录与外部账号绑定要求，供全局设置和域名覆盖共用。

use super::AcmeAuthority;
use anyhow::{Context, Result, bail, ensure};
use http::Uri;

impl AcmeAuthority {
    /// 持久化和执行时使用同一组目录及超时校验。
    pub fn validate(&self) -> Result<()> {
        self.checked_directory().map(|_| ())
    }

    /// 未指定租户目录时使用机构的公开目录。
    pub fn directory(&self) -> Result<String> {
        self.checked_directory().map(str::to_owned)
    }

    /// ZeroSSL 支持按邮箱申请绑定凭据，自定义机构按实际服务要求提供。
    pub fn requires_eab(&self) -> bool {
        matches!(
            self.issuer.as_str(),
            "actalis" | "digicert" | "globalsign" | "google" | "sectigo" | "sslcom" | "litessl"
        )
    }

    fn checked_directory(&self) -> Result<&str> {
        ensure!(
            (30..=420).contains(&self.order_timeout_seconds),
            "ACME 订单超时须为 30 至 420 秒"
        );
        let (default, tenant_domain) = match self.issuer.as_str() {
            "letsencrypt" => ("https://acme-v02.api.letsencrypt.org/directory", None),
            "letsencrypt_staging" => (
                "https://acme-staging-v02.api.letsencrypt.org/directory",
                None,
            ),
            "actalis" => ("https://acme-api.actalis.com/acme/directory", None),
            "digicert" => (
                "https://acme.digicert.com/v2/acme/directory",
                Some("digicert.com"),
            ),
            "globalsign" => (
                "https://emea.acme.atlas.globalsign.com/directory",
                Some("globalsign.com"),
            ),
            "google" => ("https://dv.acme-v02.api.pki.goog/directory", None),
            "sectigo" => ("https://acme.sectigo.com/v2/DV", Some("sectigo.com")),
            "sslcom" => ("https://acme.ssl.com/sslcom-dv-rsa", Some("ssl.com")),
            "zerossl" => ("https://acme.zerossl.com/v2/DV90", None),
            "litessl" => ("https://acme.litessl.com/acme/v2/directory", None),
            "custom" => {
                let url = self
                    .directory_url
                    .as_deref()
                    .context("请填写自定义 ACME 目录地址")?;
                let uri = parse_directory(url)?;
                // lego 对该主机会主动向 ZeroSSL 申请邮箱绑定，必须显式选择该机构。
                ensure!(
                    !uri.host()
                        .is_some_and(|host| host.eq_ignore_ascii_case("acme.zerossl.com")),
                    "请直接选择 ZeroSSL 签发机构"
                );
                return Ok(url);
            }
            _ => bail!("不支持的 ACME 签发机构"),
        };
        let Some(url) = self.directory_url.as_deref().filter(|url| *url != default) else {
            return Ok(default);
        };
        let suffix = tenant_domain.context("该机构仅支持预置的 ACME 目录")?;
        let uri = parse_directory(url)?;
        let host = uri
            .host()
            .context("ACME 目录缺少主机")?
            .to_ascii_lowercase();
        ensure!(
            (host == suffix
                || host
                    .strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.ends_with('.')))
                && uri.port_u16().unwrap_or(443) == 443,
            "ACME 租户目录须使用所选机构的域名及 HTTPS 默认端口"
        );
        Ok(url)
    }
}

/// 拒绝各 HTTP 实现可能产生歧义的地址，错误信息不回显租户目录。
fn parse_directory(url: &str) -> Result<Uri> {
    ensure!(
        url.len() <= 2048
            && url.bytes().all(|byte| byte.is_ascii_graphic())
            && !url.contains(['?', '#', '\\']),
        "ACME 目录地址不得包含空白、查询参数或片段，长度不能超过 2048 字节"
    );
    let uri = url.parse::<Uri>().context("ACME 目录地址格式无效")?;
    ensure!(uri.scheme_str() == Some("https"), "ACME 目录须使用 HTTPS");
    let authority = uri.authority().context("ACME 目录缺少主机")?;
    let host = authority.host();
    ensure!(
        !authority.as_str().contains('@') && valid_host(host),
        "ACME 目录主机无效或包含用户信息"
    );
    // http::Uri 对非法端口可能返回 None，不能将其误认为省略端口。
    if authority.as_str() != host {
        let port = authority
            .as_str()
            .strip_prefix(host)
            .and_then(|s| s.strip_prefix(':'));
        ensure!(
            port.is_some_and(|s| s.bytes().all(|v| v.is_ascii_digit()))
                && uri.port_u16().is_some_and(|port| port != 0),
            "ACME 目录端口无效"
        );
    }
    Ok(uri)
}

fn valid_host(host: &str) -> bool {
    if let Some(literal) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return literal.parse::<std::net::Ipv6Addr>().is_ok();
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|v| v.is_ascii_alphanumeric() || v == b'-')
        })
}
