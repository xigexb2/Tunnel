//! 根 CA 文件用于首次签发和同根轮换，私钥只在生成 Tunnel CA 时读取。

use super::{TrustStageResult, ca, parse, pem_cert, write_material, write_stage};
use crate::{fingerprint, issuer_params, named_ca, now, pqc, pqc_certificates};
use anyhow::{Context, Result, ensure};
use rcgen::{BasicConstraints, IsCa, KeyUsagePurpose, PublicKeyData};
use rustls::pki_types::CertificateDer;
use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

/// 部署根的公开证书及其 PKCS #8 私钥路径。
#[derive(Clone)]
pub struct RootCaFiles {
    pem: PathBuf,
    key: PathBuf,
}

impl RootCaFiles {
    pub fn new(pem: PathBuf, key: PathBuf) -> Self {
        Self { pem, key }
    }

    pub fn issue(&self) -> Result<IssuedIntermediate> {
        let root = self.read_certificate()?;
        self.sign(&root)
    }

    pub fn check_signing_root(&self, expected: &str) -> Result<()> {
        check_signing_root(&self.read_certificate()?, expected)
    }

    pub fn issue_successor(&self, output: &Path, expected: &str) -> Result<TrustStageResult> {
        let root = self.read_certificate()?;
        check_signing_root(&root, expected)?;
        self.sign(&root)?.write(output)
    }

    fn read_certificate(&self) -> Result<Zeroizing<String>> {
        read_pem(&self.pem, 64 * 1024, "CERTIFICATE")
            .with_context(|| format!("读取根证书 {}", self.pem.display()))
    }

    fn sign(&self, root: &str) -> Result<IssuedIntermediate> {
        let key = read_pem(&self.key, 8 * 1024, "PRIVATE KEY")
            .with_context(|| format!("读取根私钥 {}", self.key.display()))?;
        issue_intermediate(root, &key)
    }
}

fn read_pem(path: &Path, limit: u64, label: &str) -> Result<Zeroizing<String>> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "根 CA 文件必须为普通文件"
    );
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "根 CA 文件必须为普通文件");
    #[cfg(unix)]
    if label == "PRIVATE KEY" {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "根私钥仅允许所有者访问"
        );
    }
    let mut content = Zeroizing::new(String::new());
    file.take(limit + 1).read_to_string(&mut content)?;
    ensure!(content.len() as u64 <= limit, "根 CA 文件过大");
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut lines = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    ensure!(
        lines.next() == Some(begin.as_str()),
        "根 CA 文件 PEM 首行无效"
    );
    for line in lines.by_ref() {
        if line == end {
            ensure!(lines.next().is_none(), "根 CA 文件含多余的 PEM 内容");
            return Ok(content);
        }
        ensure!(
            line.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')),
            "根 CA 文件含意外的 PEM 内容"
        );
    }
    anyhow::bail!("根 CA 文件缺少 PEM 结束标记")
}

fn root_certificate(pem: &str) -> Result<CertificateDer<'static>> {
    let mut roots = pqc_certificates(pem)?;
    ensure!(roots.len() == 1, "根证书文件必须只包含一个根证书");
    Ok(roots.remove(0))
}

/// 离线生成根证书和 PKCS #8 私钥，并返回根证书指纹。
pub fn generate_root(output: &Path) -> Result<String> {
    let key_pair = pqc::CertificateKey::new(None)?;
    let mut params = named_ca("Tunnel Root CA", 3650, &key_pair);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&rand::random::<[u8; 16]>()));
    let certificate = params.self_signed(&key_pair)?;
    let pem = certificate.pem();
    let private_key = Zeroizing::new(key_pair.serialize_pem()?);
    write_material(
        output,
        &[
            ("root.pem", pem.as_bytes()),
            ("root.key", private_key.as_bytes()),
        ],
    )?;
    Ok(fingerprint(certificate.der().as_ref()))
}

fn check_signing_root(pem: &str, expected: &str) -> Result<()> {
    let root = root_certificate(pem)?;
    ensure!(
        fingerprint(root.as_ref()) == expected,
        "根证书与当前 Tunnel CA 的签发根不一致"
    );
    Ok(())
}

/// 从独立根 CA 目录生成后继 Tunnel CA。
pub fn issue_successor(root_dir: &Path, output: &Path) -> Result<TrustStageResult> {
    RootCaFiles::new(root_dir.join("root.pem"), root_dir.join("root.key"))
        .issue()?
        .write(output)
}

/// 生成的 Tunnel CA 及公开的根证书。
pub struct IssuedIntermediate {
    pub root: String,
    pub certificate: String,
    pub key: Zeroizing<String>,
    trust: TrustStageResult,
}

impl IssuedIntermediate {
    fn write(self, output: &Path) -> Result<TrustStageResult> {
        write_stage(output, &self.root, &self.certificate, &self.key)?;
        Ok(self.trust)
    }
}

/// 用根 CA 签发 Tunnel CA，有效期不超过根证书。
pub fn issue_intermediate(root_pem: &str, root_key_pem: &str) -> Result<IssuedIntermediate> {
    let root_der = root_certificate(root_pem)?;
    let root = parse(&root_der)?;
    ca(&root, true)?;
    ensure!(root.validity().is_valid(), "根证书未生效或已过期");
    pqc::verify_signed(&root, &root).context("根证书自签名无效")?;
    let root_key = pqc::CertificateKey::new(Some(root_key_pem))?;
    ensure!(
        root_key.subject_public_key_info() == root.public_key().raw,
        "根私钥与证书不匹配"
    );
    let root_issuer = rcgen::Issuer::from_ca_cert_der(&root_der, root_key)?;
    let issuer_key = pqc::CertificateKey::new(None)?;
    let mut params = issuer_params(&issuer_key);
    params.not_before = params
        .not_before
        .max(root.validity().not_before.to_datetime());
    params.not_after = params
        .not_after
        .min(root.validity().not_after.to_datetime());
    ensure!(
        params.not_after.unix_timestamp() >= now() + 3600,
        "根证书剩余有效期不足一小时"
    );
    let issuer = params.signed_by(&issuer_key, &root_issuer)?;
    let issued = parse(issuer.der())?;
    pqc::verify_signed(&issued, &root)
        .context("根证书的主题名称或公钥无法用于签发，请检查 CA 证书格式")?;
    let signing_root = fingerprint(root_der.as_ref());
    Ok(IssuedIntermediate {
        root: pem_cert(&root_der),
        certificate: issuer.pem(),
        key: Zeroizing::new(issuer_key.serialize_pem()?),
        trust: TrustStageResult {
            issuer: fingerprint(issuer.der().as_ref()),
            trusted_roots: vec![signing_root.clone()],
            signing_root,
        },
    })
}
