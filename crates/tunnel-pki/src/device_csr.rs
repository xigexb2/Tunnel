//! 设备领证申请。首次部署尚不知道设备编号，更换登记密钥时要求目标与本机设备一致

use super::{fingerprint, named, parse_certificate, pqc, pqc_certificates};
use anyhow::{Context, Result, ensure};
use rcgen::PublicKeyData;
use uuid::Uuid;

/// 已通过签名验证的设备证书申请，可在查询与签发之间复用
pub struct DeviceCsr(pub(super) pqc::CsrPublicKey);

impl DeviceCsr {
    /// 校验 ML-DSA-87 申请的边界与持钥签名，保留签发所需的公钥
    pub fn parse(pem: &str) -> Result<Self> {
        Ok(Self(pqc::csr_public_key(pem)?))
    }

    /// 同一公钥的多次 CSR 提交共享同一个摘要
    pub fn public_key_digest(&self) -> String {
        fingerprint(self.0.der_bytes())
    }

    /// 初次登记使用通用名，带设备编号的申请只能缩小已授权范围
    pub fn matches_device(&self, device: &str) -> bool {
        self.0
            .common_name
            .as_deref()
            .is_some_and(|subject| subject == "device" || subject == device)
    }
}

/// 复用给定私钥或生成新钥，返回 PKCS #8 私钥与对应 CSR 的 PEM 文本
pub fn make_csr(key_pem: Option<&str>) -> Result<(String, String)> {
    let key = pqc::CertificateKey::new(key_pem)?;
    let csr = named("device", 1).serialize_request(&key)?;
    Ok((key.serialize_pem()?, csr.pem()?))
}

/// 将原证书设备编号签入新申请。原证书可以过期，签发授权仍由服务端认证登记密钥
pub fn make_device_bound_csr(previous_chain: &str, key_pem: &str) -> Result<String> {
    let chain = pqc_certificates(previous_chain)?;
    let leaf = parse_certificate(chain.first().context("缺少本机设备证书")?.as_ref())?;
    let mut names = leaf.subject().iter_common_name();
    let device = names.next().context("原证书缺少设备编号")?.as_str()?;
    ensure!(
        names.next().is_none() && Uuid::parse_str(device)?.to_string() == device,
        "原证书设备编号无效"
    );
    let key = pqc::CertificateKey::new(Some(key_pem))?;
    Ok(named(device, 1).serialize_request(&key)?.pem()?)
}
