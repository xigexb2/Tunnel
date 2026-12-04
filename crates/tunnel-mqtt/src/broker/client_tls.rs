//! 校验 Broker 客户端证书与私钥配对，并保护进程内的私钥副本。

use anyhow::{Context, Result, ensure};
use rustls::{
    crypto::ring::sign::any_supported_type,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    sign::CertifiedKey,
};
use zeroize::Zeroizing;

#[derive(PartialEq, Eq)]
pub struct ClientTlsIdentity {
    certificate: Vec<u8>,
    private_key: Zeroizing<Vec<u8>>,
}

impl ClientTlsIdentity {
    pub fn new(certificate: Vec<u8>, private_key: Zeroizing<Vec<u8>>) -> Result<Self> {
        let (chain, key) = parse(&certificate, &private_key)?;
        CertifiedKey::new(chain, any_supported_type(&key)?).keys_match()?;
        Ok(Self {
            certificate,
            private_key,
        })
    }

    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    pub fn private_key(&self) -> &[u8] {
        &self.private_key
    }
}

pub(super) fn parse(
    certificate: &[u8],
    private_key: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let chain = CertificateDer::pem_slice_iter(certificate).collect::<Result<Vec<_>, _>>()?;
    ensure!(!chain.is_empty(), "MQTT 客户端证书链为空");
    let key = PrivateKeyDer::from_pem_slice(private_key)
        .context("MQTT 客户端私钥文件中没有受支持的私钥")?;
    Ok((chain, key))
}
