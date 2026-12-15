//! 将 ACME 账户绑定与 DNS 校验选项交给隔离的 lego 签发进程。

use super::provider::dns_option;
use tokio::process::Command;
use tunnel_management::acme::{AcmeEab, IssueError};
use tunnel_storage::{AcmeAuthority, AcmeOptions, DomainAcmeProvider};

/// 调用方已合并全局机构并清空子进程环境。优先校验所有参数，避免无效设置触发签发。
pub(super) async fn configure(
    command: &mut Command,
    options: &AcmeOptions,
    provider: DomainAcmeProvider,
    eab: Option<&AcmeEab>,
    email: &str,
) -> Result<(), IssueError> {
    options
        .validate(provider)
        .map_err(|_| IssueError::Credential)?;
    let authority = options.authority.as_ref().ok_or(IssueError::Credential)?;
    configure_account(command, authority, eab, email)?;
    if provider != DomainAcmeProvider::Http01 {
        configure_dns(command, options, provider)?;
    }
    Ok(())
}

/// 手动 EAB 只能通过子进程环境传入。使用已注册账户续签时避免重复获取绑定凭据。
fn configure_account(
    command: &mut Command,
    authority: &AcmeAuthority,
    eab: Option<&AcmeEab>,
    email: &str,
) -> Result<(), IssueError> {
    let directory = authority.directory().map_err(|_| IssueError::Credential)?;
    // lego 根据目录前缀自动向 ZeroSSL 提交邮箱，仅明确选择该机构时允许触发。
    if directory.starts_with("https://acme.zerossl.com/") != (authority.issuer == "zerossl") {
        return Err(IssueError::Credential);
    }
    let Some(binding) = eab else {
        if authority.requires_eab() || (authority.issuer == "zerossl" && email.is_empty()) {
            return Err(IssueError::Credential);
        }
        // lego v5.8.2 在首次注册 ZeroSSL 账户时用 --email 自动申请 EAB。
        return Ok(());
    };
    if matches!(
        authority.issuer.as_str(),
        "letsencrypt" | "letsencrypt_staging"
    ) {
        return Err(IssueError::Credential);
    }
    binding.validate().map_err(|_| IssueError::Credential)?;
    command
        .env("LEGO_EAB", "true")
        .env("LEGO_EAB_KID", binding.kid.as_str())
        .env("LEGO_EAB_HMAC", binding.hmac.as_str());
    Ok(())
}

/// lego 的权威查询超时以整数秒表示，固定等待使用带单位时长并替代 TXT 传播检查。
fn configure_dns(
    command: &mut Command,
    options: &AcmeOptions,
    provider: DomainAcmeProvider,
) -> Result<(), IssueError> {
    for resolver in &options.dns_resolvers {
        command.arg("--dns.resolvers");
        if resolver.contains(':') {
            command.arg(resolver);
        } else {
            command.arg(format!("{resolver}:53"));
        }
    }
    if let Some(seconds) = options.dns_wait_seconds {
        command
            .arg("--dns.propagation.wait")
            .arg(format!("{seconds}s"));
    }
    if let Some(seconds) = options.dns_timeout_seconds {
        command.arg("--dns.timeout").arg(seconds.to_string());
    }
    if let Some(ttl) = options.dns_ttl_seconds {
        command.env(dns_option(provider, "TTL")?, ttl.to_string());
    }
    if options.disable_cname {
        command.env("LEGO_DISABLE_CNAME_SUPPORT", "true");
    }
    Ok(())
}
