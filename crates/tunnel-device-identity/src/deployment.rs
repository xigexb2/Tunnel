//! 首次部署从独立 PEM 文件加载证书链、私钥和 Tunnel CA。

use super::store::read_identity_file;
use anyhow::{Context, Result, bail, ensure};
use std::path::{Path, PathBuf};
use tunnel_pki::{self as pki, Identity};

/// 预部署的 PEM 文件路径，首次加载要求三项齐备并属于同一签发链
#[derive(Clone, PartialEq, Eq)]
pub struct DeploymentFiles {
    pub certificate: Option<PathBuf>,
    pub certificate_key: Option<PathBuf>,
    pub tunnel_ca: Option<PathBuf>,
}

impl DeploymentFiles {
    pub(super) fn load(&self) -> Result<(Identity, String)> {
        let chain = required_pem(
            self.certificate
                .as_deref()
                .context("请设置客户端证书链 certificate")?,
            "CERTIFICATE",
            2,
            false,
        )?;
        let key = required_pem(
            self.certificate_key
                .as_deref()
                .context("请设置客户端私钥 certificate_key")?,
            "PRIVATE KEY",
            1,
            true,
        )?;
        let ca_path = self
            .tunnel_ca
            .as_deref()
            .context("请设置 Tunnel CA 证书 tunnel_ca")?;
        let tunnel_ca = required_pem(ca_path, "CERTIFICATE", 1, false)?;
        check_tunnel_ca(&tunnel_ca)?;
        let chain_certificates = pki::certificates(&chain)?;
        let ca_certificates = pki::certificates(&tunnel_ca)?;
        ensure!(
            chain_certificates.get(1..) == Some(ca_certificates.as_slice()),
            "客户端证书链的签发者与 tunnel_ca 不一致"
        );
        let expires_at = pki::device_certificate_expires_at(&chain)?;
        let identity = Identity {
            chain,
            key,
            expires_at,
        };
        pki::verify_device(&tunnel_ca, &identity)?;
        Ok((identity, tunnel_ca))
    }

    /// 读取用于更新网关信任的 Tunnel CA，未配置或文件不存在时返回 `None`
    pub(super) fn configured_tunnel_ca(&self) -> Result<Option<String>> {
        let Some(path) = &self.tunnel_ca else {
            return Ok(None);
        };
        let pem = read_pem(path, "CERTIFICATE", 1, false)?;
        if let Some(pem) = &pem {
            check_tunnel_ca(pem)?;
        }
        Ok(pem)
    }
}

fn required_pem(path: &Path, label: &str, count: usize, private: bool) -> Result<String> {
    read_pem(path, label, count, private)?
        .with_context(|| format!("找不到客户端部署文件 {}", path.display()))
}

fn read_pem(path: &Path, label: &str, count: usize, private: bool) -> Result<Option<String>> {
    const MAX_CERTIFICATE_BYTES: u64 = 64 * 1024;
    const MAX_KEY_BYTES: u64 = 8 * 1024;
    let limit = if private {
        MAX_KEY_BYTES
    } else {
        MAX_CERTIFICATE_BYTES
    };
    let Some(bytes) = read_identity_file(path, limit, private)
        .with_context(|| format!("读取客户端部署文件 {}", path.display()))?
    else {
        return Ok(None);
    };
    let pem = String::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("客户端部署文件必须采用 UTF-8 {}", path.display()))?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    // 拒绝额外 PEM 块及其余非空文本，确保读取方只使用约定的部署材料
    let mut lines = pem.lines().map(str::trim).filter(|line| !line.is_empty());
    for _ in 0..count {
        ensure!(
            lines.next() == Some(begin.as_str()),
            "PEM 类型或数量无效 {}",
            path.display()
        );
        loop {
            let line = lines
                .next()
                .with_context(|| format!("PEM 缺少结束标记 {}", path.display()))?;
            if line == end {
                break;
            }
            ensure!(
                line.bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')),
                "PEM 格式无效 {}",
                path.display()
            );
        }
    }
    ensure!(
        lines.next().is_none(),
        "客户端部署文件含多余内容 {}",
        path.display()
    );
    Ok(Some(pem))
}

pub(super) fn check_tunnel_ca(pem: &str) -> Result<()> {
    let certificates = pki::certificates(pem)?;
    let [certificate] = certificates.as_slice() else {
        bail!("Tunnel CA 文件须包含一张证书");
    };
    pki::verify_p2p_anchor(pem, certificate.as_ref()).context("验证 Tunnel CA 证书")
}
