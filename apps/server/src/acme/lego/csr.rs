//! 用复用或自定义的业务私钥在内存签署 PKCS#10 请求，签发进程只读取公开的 CSR。

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};
use tunnel_management::acme::IssueError;
use tunnel_storage::AcmeOptions;
use zeroize::Zeroizing;

/// 调用方提供签发工作区内未占用的路径，并负责在子进程退出后清理请求。
pub(super) fn write(
    path: &Path,
    host: &str,
    private_key_pem: &str,
    options: &AcmeOptions,
) -> Result<(), IssueError> {
    if options.additional_domains.len() >= 100
        || (!options.omit_common_name && host.len() > 64)
        || !matches!(options.key_source.as_str(), "reuse" | "custom")
        || private_key_pem.len() > 16 * 1024
    {
        return Err(IssueError::Credential);
    }
    // 保持订单顺序，主域名排在首位，通配和精确域名分别作为独立的 SAN。
    let mut names = Vec::with_capacity(options.additional_domains.len() + 1);
    let mut seen = HashSet::with_capacity(names.capacity());
    for name in std::iter::once(host).chain(options.additional_domains.iter().map(String::as_str)) {
        if !super::valid_host(name) || !seen.insert(name) {
            return Err(IssueError::Credential);
        }
        names.push(name.to_owned());
    }
    let algorithm = tunnel_gateway::business_key_algorithm(private_key_pem)
        .map_err(|_| IssueError::Credential)?;
    if algorithm != options.key_algorithm {
        return Err(IssueError::Credential);
    }
    let mut params = CertificateParams::new(names).map_err(|_| IssueError::Credential)?;
    // 清除库默认的通用名称。即使省略 CN，SAN 也必须包含完整的申请域名。
    params.distinguished_name = DistinguishedName::new();
    if !options.omit_common_name {
        params.distinguished_name.push(DnType::CommonName, host);
    }
    let request = {
        let der = rustls_pemfile::private_key(&mut private_key_pem.as_bytes())
            .map_err(|_| IssueError::Credential)?
            .ok_or(IssueError::Credential)?;
        let der = Zeroizing::new(der);
        let key = Zeroizing::new(KeyPair::try_from(&*der).map_err(|_| IssueError::Credential)?);
        params
            .serialize_request(&*key)
            .map_err(|_| IssueError::Certificate)?
    };
    let pem = request.pem().map_err(|_| IssueError::Certificate)?;
    let mut output = OpenOptions::new();
    output.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        output.mode(0o600);
    }
    let mut file = output.open(path).map_err(|_| IssueError::Unavailable)?;
    if file.write_all(pem.as_bytes()).is_err() {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(IssueError::Unavailable);
    }
    Ok(())
}
