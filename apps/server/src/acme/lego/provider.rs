//! 将已校验的渠道凭据映射到 lego 仅使用的环境变量。

use tokio::process::Command;
use tunnel_management::acme::{Credentials, IssueError};
use tunnel_storage::DomainAcmeProvider;

/// 把 DNS 服务商配置映射到签发子进程，证书操作所需密钥不进入命令参数
pub(super) fn configure(
    command: &mut Command,
    provider: DomainAcmeProvider,
    value: &Credentials,
) -> Result<(), IssueError> {
    let provider_code = match provider {
        DomainAcmeProvider::Cloudflare => {
            command
                .env(
                    "CLOUDFLARE_DNS_API_TOKEN",
                    required(value.api_token.as_deref().map(String::as_str))?,
                )
                .env("CLOUDFLARE_PROPAGATION_TIMEOUT", "300");
            "cloudflare"
        }
        DomainAcmeProvider::Alidns => {
            command
                .env(
                    "ALICLOUD_ACCESS_KEY",
                    required(value.access_key_id.as_deref().map(String::as_str))?,
                )
                .env(
                    "ALICLOUD_SECRET_KEY",
                    required(value.access_key_secret.as_deref().map(String::as_str))?,
                )
                .env("ALICLOUD_PROPAGATION_TIMEOUT", "300");
            "alidns"
        }
        DomainAcmeProvider::Tencentcloud => {
            command
                .env(
                    "TENCENTCLOUD_SECRET_ID",
                    required(value.secret_id.as_deref().map(String::as_str))?,
                )
                .env(
                    "TENCENTCLOUD_SECRET_KEY",
                    required(value.secret_key.as_deref().map(String::as_str))?,
                )
                .env("TENCENTCLOUD_PROPAGATION_TIMEOUT", "300");
            "tencentcloud"
        }
        DomainAcmeProvider::Route53 => {
            command
                .env(
                    "AWS_ACCESS_KEY_ID",
                    required(value.access_key_id.as_deref().map(String::as_str))?,
                )
                .env(
                    "AWS_SECRET_ACCESS_KEY",
                    required(value.access_key_secret.as_deref().map(String::as_str))?,
                )
                .env("AWS_EC2_METADATA_DISABLED", "true")
                .env("AWS_REGION", "us-east-1")
                .env("AWS_PROPAGATION_TIMEOUT", "300");
            "route53"
        }
    };
    command.args(["--dns", provider_code]);
    Ok(())
}

fn required(value: Option<&str>) -> Result<&str, IssueError> {
    value
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 256
                && value.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .ok_or(IssueError::Credential)
}
