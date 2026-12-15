//! 根 CA 文件用于首次签发和同根轮换，私钥只在生成 Tunnel CA 时读取。

use super::{TrustStageResult, ca, parse, pem_cert, write_stage};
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
    /// 保存文件路径，读取与校验延迟到签发或轮换预检
    pub fn new(pem: PathBuf, key: PathBuf) -> Self {
        Self { pem, key }
    }

    /// 读取离线根证书与私钥，签发新的 Tunnel CA 并返回内存材料
    pub fn issue(&self) -> Result<IssuedIntermediate> {
        let root = self.read_certificate()?;
        self.sign(&root)
    }

    /// 仅用公开证书核对指定根指纹，无需加载离线根私钥
    pub fn check_signing_root(&self, expected: &str) -> Result<()> {
        check_signing_root(&self.read_certificate()?, expected)
    }

    /// 核对当前签发根后生成同根后继，并将完整材料发布到新目录
    pub fn issue_successor(&self, output: &Path, expected: &str) -> Result<TrustStageResult> {
        let root = self.read_certificate()?;
        check_signing_root(&root, expected)?;
        self.sign(&root)?.write(output)
    }

    fn read_certificate(&self) -> Result<Zeroizing<String>> {
        read_pem(&self.pem, 64 * 1024, "CERTIFICATE", 1)
    }

    fn sign(&self, root: &str) -> Result<IssuedIntermediate> {
        let key = read_pem(&self.key, 8 * 1024, "PRIVATE KEY", 1)?;
        issue_intermediate(root, &key)
    }
}

pub(super) fn read_pem(
    path: &Path,
    limit: u64,
    label: &str,
    max_blocks: usize,
) -> Result<Zeroizing<String>> {
    read_pem_file(path, limit, label, max_blocks)
        .with_context(|| format!("读取 PKI 材料 {}", path.display()))
}

fn read_pem_file(
    path: &Path,
    limit: u64,
    label: &str,
    max_blocks: usize,
) -> Result<Zeroizing<String>> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "PKI 材料必须为普通文件"
    );
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "PKI 材料必须为普通文件");
    #[cfg(unix)]
    if label == "PRIVATE KEY" {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "PKI 私钥仅允许所有者访问"
        );
    }
    let mut content = Zeroizing::new(String::new());
    // 读取时保留一个探测字节，增长中的文件也不能突破内存上限
    file.take(limit + 1).read_to_string(&mut content)?;
    ensure!(content.len() as u64 <= limit, "PKI 材料过大");
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut lines = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    let mut blocks = 0;
    while let Some(start) = lines.next() {
        ensure!(start == begin && blocks < max_blocks, "PEM 类型或数量无效");
        loop {
            let line = lines.next().context("缺少 PEM 结束标记")?;
            if line == end {
                break;
            }
            ensure!(
                line.bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')),
                "PEM 编码格式无效"
            );
        }
        blocks += 1;
    }
    ensure!(blocks != 0, "没有可读取的 PEM 材料");
    Ok(content)
}

fn root_certificate(pem: &str) -> Result<CertificateDer<'static>> {
    let mut roots = pqc_certificates(pem)?;
    ensure!(roots.len() == 1, "根证书文件必须只包含一个根证书");
    Ok(roots.remove(0))
}

/// 离线生成根证书和 PKCS #8 私钥，并返回根证书指纹。
pub fn generate_root(output: &Path) -> Result<String> {
    ensure!(!output.as_os_str().is_empty(), "证书目录不能为空");
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(output)
        .with_context(|| format!("创建根 CA 目录 {}", output.display()))?;
    for name in ["root.key", "root.pem"] {
        match output.join(name).symlink_metadata() {
            Ok(_) => anyhow::bail!("证书目录已有 {name}，拒绝覆盖"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("检查根 CA 目录"),
        }
    }
    let key_pair = pqc::CertificateKey::new(None)?;
    let mut params = named_ca("Tunnel Root CA", 36_500, &key_pair);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&rand::random::<[u8; 16]>()));
    let certificate = params.self_signed(&key_pair)?;
    let pem = certificate.pem();
    let private_key = Zeroizing::new(key_pair.serialize_pem()?);
    // 挂载点不能整体重命名。同目录暂存后以硬链接独占发布，两个并发命令只能有一个取得私钥文件名。
    let staging = output.join(format!(".init-{}", crate::random_secret()));
    fs::create_dir(&staging).context("创建根 CA 暂存目录")?;
    let result = (|| -> Result<()> {
        crate::write_new(&staging.join("root.key"), private_key.as_bytes())?;
        crate::write_new(&staging.join("root.pem"), pem.as_bytes())?;
        let key = output.join("root.key");
        fs::hard_link(staging.join("root.key"), &key)
            .context("发布 root.key 失败，请确认文件不存在且目录支持硬链接")?;
        if let Err(error) = fs::hard_link(staging.join("root.pem"), output.join("root.pem")) {
            fs::remove_file(key).context("撤销本次生成的 root.key")?;
            return Err(error).context("发布 root.pem 失败");
        }
        Ok(())
    })();
    let cleanup = fs::remove_dir_all(&staging);
    result?;
    cleanup.context("清理根 CA 暂存目录")?;
    #[cfg(unix)]
    File::open(output)?.sync_all()?;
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
    /// Tunnel CA 私钥在内存材料释放时清零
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
