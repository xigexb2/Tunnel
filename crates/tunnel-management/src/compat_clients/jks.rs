//! 以 Java JKS 第 2 版格式导出中微子 TLS 信任库
//!
//! 格式参考 OpenJDK 的 [`JavaKeyStore`](https://github.com/openjdk/jdk/blob/master/src/java.base/share/classes/sun/security/provider/JavaKeyStore.java)

use anyhow::{Context, Result, ensure};
use ring::digest::{Context as DigestContext, SHA1_FOR_LEGACY_USE_ONLY};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const MAGIC: u32 = 0xfeed_feed;
const VERSION: u32 = 2;
const TRUSTED_CERT_ENTRY: u32 = 2;
const CERTIFICATE_TYPE: &[u8] = b"X.509";
const INTEGRITY_LABEL: &[u8] = b"Mighty Aphrodite";
const MAX_PASSWORD_UNITS: usize = 1024;

/// 仅写入证书条目，按 JKS 格式使用密码校验文件完整性
pub(super) fn export(cert_pem: &str, password: &str) -> Result<Vec<u8>> {
    let password_units = password.encode_utf16().take(MAX_PASSWORD_UNITS + 1).count();
    ensure!(
        (1..=MAX_PASSWORD_UNITS).contains(&password_units),
        "JKS 密码须为 1 至 {MAX_PASSWORD_UNITS} 个 UTF-16 编码单元"
    );
    let certificates =
        tunnel_pki::public_certificates(cert_pem).context("读取中微子 TLS 证书链")?;
    let timestamp_ms = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;

    // JKS 各整数字段均采用大端字节序。
    let mut archive = Vec::new();
    archive.extend_from_slice(&MAGIC.to_be_bytes());
    archive.extend_from_slice(&VERSION.to_be_bytes());
    archive.extend_from_slice(&i32::try_from(certificates.len())?.to_be_bytes());
    for (index, certificate) in certificates.iter().enumerate() {
        archive.extend_from_slice(&TRUSTED_CERT_ENTRY.to_be_bytes());
        let alias = format!("neutrino-{}", index + 1);
        write_ascii_utf(&mut archive, alias.as_bytes())?;
        archive.extend_from_slice(&timestamp_ms.to_be_bytes());
        write_ascii_utf(&mut archive, CERTIFICATE_TYPE)?;
        archive.extend_from_slice(&i32::try_from(certificate.len())?.to_be_bytes());
        archive.extend_from_slice(certificate.as_ref());
    }

    // JKS 校验值为 UTF-16 大端密码、固定标记和文件正文的 SHA-1 摘要。
    let mut encoded_password = Zeroizing::new(Vec::with_capacity(password_units * 2));
    for unit in password.encode_utf16() {
        encoded_password.extend_from_slice(&unit.to_be_bytes());
    }
    let mut digest = DigestContext::new(&SHA1_FOR_LEGACY_USE_ONLY);
    digest.update(&encoded_password);
    digest.update(INTEGRITY_LABEL);
    digest.update(&archive);
    archive.extend_from_slice(digest.finish().as_ref());
    Ok(archive)
}

/// 条目别名和类型使用可打印 ASCII，其字节与 Java 修订版 UTF-8 一致
fn write_ascii_utf(archive: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    archive.extend_from_slice(&u16::try_from(value.len())?.to_be_bytes());
    archive.extend_from_slice(value);
    Ok(())
}
