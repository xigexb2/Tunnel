//! 将业务凭据映射到 lego v5.8.2 的 DNS-01 服务商环境变量。

use tokio::process::Command;
use tunnel_management::acme::{Credentials, IssueError};
use tunnel_storage::DomainAcmeProvider;
use zeroize::Zeroizing;

/// 只借用当前服务商需要的字段。密钥不进入命令行或错误文本。
type Binding<'a> = (&'static str, &'a Option<Zeroizing<String>>);

/// 部分渠道的环境变量前缀不同于命令代码，TTL 与传播超时共用同一映射。
pub(super) fn dns_option(provider: DomainAcmeProvider, option: &str) -> Result<String, IssueError> {
    let namespace = match provider {
        DomainAcmeProvider::Http01 => return Err(IssueError::Credential),
        DomainAcmeProvider::Alidns => "alicloud",
        DomainAcmeProvider::Digitalocean => "do",
        DomainAcmeProvider::Route53 => "aws",
        _ => provider.as_str(),
    };
    Ok(format!("{}_{option}", namespace.to_ascii_uppercase()))
}

/// 管理端保存和执行续签采用同一套字段校验，HTTP-01 不经过 DNS 凭据分支。
pub(super) fn configure(
    command: &mut Command,
    provider: DomainAcmeProvider,
    value: &Credentials,
) -> Result<(), IssueError> {
    use DomainAcmeProvider::*;

    if !value.valid_for(provider) {
        return Err(IssueError::Credential);
    }
    let bindings: &[Binding<'_>] = match provider {
        Http01 => return Err(IssueError::Credential),
        Cloudflare => &[("CLOUDFLARE_DNS_API_TOKEN", &value.api_token)],
        Alidns => &[
            ("ALICLOUD_ACCESS_KEY", &value.access_key_id),
            ("ALICLOUD_SECRET_KEY", &value.access_key_secret),
        ],
        Tencentcloud => &[
            ("TENCENTCLOUD_SECRET_ID", &value.secret_id),
            ("TENCENTCLOUD_SECRET_KEY", &value.secret_key),
        ],
        Route53 => &[
            ("AWS_ACCESS_KEY_ID", &value.access_key_id),
            ("AWS_SECRET_ACCESS_KEY", &value.access_key_secret),
        ],
        Huaweicloud => &[
            ("HUAWEICLOUD_ACCESS_KEY_ID", &value.access_key_id),
            ("HUAWEICLOUD_SECRET_ACCESS_KEY", &value.access_key_secret),
            ("HUAWEICLOUD_REGION", &value.region),
        ],
        Baiducloud => &[
            ("BAIDUCLOUD_ACCESS_KEY_ID", &value.access_key_id),
            ("BAIDUCLOUD_SECRET_ACCESS_KEY", &value.access_key_secret),
        ],
        Jdcloud => &[
            ("JDCLOUD_ACCESS_KEY_ID", &value.access_key_id),
            ("JDCLOUD_ACCESS_KEY_SECRET", &value.access_key_secret),
        ],
        Dnsla => &[
            ("DNSLA_API_ID", &value.access_key_id),
            ("DNSLA_API_SECRET", &value.access_key_secret),
        ],
        Gname => &[
            ("GNAME_APP_ID", &value.access_key_id),
            ("GNAME_APP_KEY", &value.access_key_secret),
        ],
        Digitalocean => &[("DO_AUTH_TOKEN", &value.api_token)],
        Godaddyv3 => &[("GODADDYV3_PERSONAL_ACCESS_TOKEN", &value.api_token)],
        Porkbun => &[
            ("PORKBUN_API_KEY", &value.access_key_id),
            ("PORKBUN_SECRET_API_KEY", &value.access_key_secret),
        ],
        Linode => &[("LINODE_TOKEN", &value.api_token)],
        Vultr => &[("VULTR_API_KEY", &value.api_token)],
        Vercel => &[("VERCEL_API_TOKEN", &value.api_token)],
        Netlify => &[("NETLIFY_TOKEN", &value.api_token)],
        Gandiv5 => &[("GANDIV5_PERSONAL_ACCESS_TOKEN", &value.api_token)],
    };
    for &(name, field) in bindings {
        let text = field.as_deref().ok_or(IssueError::Credential)?;
        command.env(name, text);
    }
    command.env(dns_option(provider, "PROPAGATION_TIMEOUT")?, "300");
    if provider == Route53 {
        command
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .env("AWS_REGION", "us-east-1");
    }
    command.args(["--dns", provider.as_str()]);
    Ok(())
}
