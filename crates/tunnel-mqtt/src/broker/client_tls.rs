//! 校验 Broker 客户端证书与私钥配对，并保护进程内的私钥副本。

use anyhow::{Context, Result};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    sign::CertifiedKey,
};
use tunnel_pki::{pqc_provider, validate_pqc_chain};
use zeroize::Zeroizing;

/// 注入 Broker TLS 客户端配置的成对 PEM 材料，私钥缓冲区释放时清零
#[derive(PartialEq, Eq)]
pub struct ClientTlsIdentity {
    certificate: Vec<u8>,
    private_key: Zeroizing<Vec<u8>>,
}

impl ClientTlsIdentity {
    /// 校验证书链算法以及证书与私钥配对情况
    pub fn new(certificate: Vec<u8>, private_key: Zeroizing<Vec<u8>>) -> Result<Self> {
        let (chain, key) = parse(&certificate, &private_key)?;
        let key = pqc_provider().key_provider.load_private_key(key)?;
        CertifiedKey::new(chain, key).keys_match()?;
        Ok(Self {
            certificate,
            private_key,
        })
    }

    /// 借用原始证书 PEM
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    /// 借用私钥 PEM，调用方应限制借用范围并避免将内容写入日志
    pub fn private_key(&self) -> &[u8] {
        &self.private_key
    }
}

pub(super) fn parse(
    certificate: &[u8],
    private_key: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let chain = CertificateDer::pem_slice_iter(certificate).collect::<Result<Vec<_>, _>>()?;
    validate_pqc_chain(&chain).context("校验 MQTT 客户端 ML-DSA-65 证书链")?;
    let key = PrivateKeyDer::from_pem_slice(private_key)
        .context("MQTT 客户端私钥文件中没有受支持的私钥")?;
    Ok((chain, key))
}
