#![forbid(unsafe_code)]

//! 根签发中间 CA，设备生成自己的私钥并提交 CSR

use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PublicKeyData,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, UnixTime},
    server::WebPkiClientVerifier,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufReader, Write},
    path::Path,
    sync::Arc,
};
use time::{Duration, OffsetDateTime};
use x509_parser::prelude::parse_x509_certificate;

mod server_certificate;
pub use server_certificate::{ServerCertificate, verify_server, verify_server_at};

#[derive(Deserialize, Serialize)]
pub struct Identity {
    pub chain: String,
    pub key: String,
    pub expires_at: i64,
}

pub struct Issuer {
    certificate: Certificate,
    key: KeyPair,
    chain: String,
    expires_at: i64,
}

pub fn random_secret() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

pub fn fingerprint(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(bytes))
}

pub fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn bounds(params: &mut CertificateParams, days: i64) {
    let time = OffsetDateTime::now_utc();
    params.not_before = time - Duration::minutes(2);
    params.not_after = time + Duration::days(days);
}

fn named(name: &str, days: i64) -> CertificateParams {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    bounds(&mut params, days);
    params
}

/// 首次配置须使用两个独立目录，根私钥只写入离线目录
pub fn initialize(online: &Path, offline: &Path) -> Result<()> {
    ensure!(
        !online.exists() && !offline.exists(),
        "PKI 初始化目录必须尚不存在"
    );
    fs::create_dir(online)?;
    fs::create_dir(offline)?;
    let root_key = KeyPair::generate()?;
    let mut root = named("xigexb Offline Root", 3650);
    root.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    root.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root = root.self_signed(&root_key)?;
    let issuer_key = KeyPair::generate()?;
    let mut issuer = named("xigexb Issuer", 180);
    issuer.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    issuer.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let issuer = issuer.signed_by(&issuer_key, &root, &root_key)?;
    write_new(
        &offline.join("root.key"),
        root_key.serialize_pem().as_bytes(),
    )?;
    write_new(&offline.join("root.pem"), root.pem().as_bytes())?;
    write_new(&online.join("root.pem"), root.pem().as_bytes())?;
    write_new(
        &online.join("issuer.key"),
        issuer_key.serialize_pem().as_bytes(),
    )?;
    write_new(&online.join("issuer.pem"), issuer.pem().as_bytes())?;
    Ok(())
}

pub fn certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let certs = rustls_pemfile::certs(&mut BufReader::new(pem.as_bytes()))
        .collect::<std::io::Result<Vec<_>>>()?;
    ensure!(!certs.is_empty(), "没有可读取的证书");
    Ok(certs)
}

fn key(pem: &str) -> Result<PrivateKeyDer<'static>> {
    rustls_pemfile::private_key(&mut BufReader::new(pem.as_bytes()))?.context("没有可读取的私钥")
}

fn roots(pem: &str) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    for cert in certificates(pem)? {
        store.add(cert)?;
    }
    Ok(store)
}

impl Issuer {
    pub fn load(dir: &Path) -> Result<Self> {
        let chain = fs::read_to_string(dir.join("issuer.pem"))?;
        let key = KeyPair::from_pem(&fs::read_to_string(dir.join("issuer.key"))?)?;
        let certs = certificates(&chain)?;
        let (_, cert) =
            parse_x509_certificate(certs[0].as_ref()).map_err(|_| anyhow!("中间 CA 证书无效"))?;
        let root_pem = fs::read_to_string(dir.join("root.pem"))?;
        let root_certs = certificates(&root_pem)?;
        let (_, root) =
            parse_x509_certificate(root_certs[0].as_ref()).map_err(|_| anyhow!("根证书无效"))?;
        cert.verify_signature(Some(root.public_key()))?;
        ensure!(
            cert.issuer() == root.subject()
                && cert.is_ca()
                && root.validity().is_valid()
                && cert.validity().is_valid(),
            "签发链无效或已过期"
        );
        let params = CertificateParams::from_ca_cert_pem(&chain)?;
        let certificate = params.self_signed(&key)?;
        let generated = certificate.der();
        let (_, generated) =
            parse_x509_certificate(generated.as_ref()).map_err(|_| anyhow!("签发密钥无法验证"))?;
        ensure!(
            generated.public_key().raw == cert.public_key().raw,
            "中间 CA 私钥与证书不匹配"
        );
        Ok(Self {
            certificate,
            key,
            expires_at: cert
                .validity()
                .not_after
                .timestamp()
                .min(root.validity().not_after.timestamp()),
            chain,
        })
    }

    fn leaf(
        &self,
        mut params: CertificateParams,
        usage: ExtendedKeyUsagePurpose,
    ) -> Result<CertificateParams> {
        bounds(&mut params, 1);
        let expiry = params.not_after.unix_timestamp().min(self.expires_at);
        ensure!(expiry >= now() + 3600, "签发 CA 剩余有效期不足");
        params.not_after = OffsetDateTime::from_unix_timestamp(expiry)?;
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&rand::random::<[u8; 16]>()));
        params.extended_key_usages = vec![usage];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        Ok(params)
    }

    pub fn server(&self, host: &str) -> Result<Identity> {
        self.server_with_key(host, None)
    }

    /// 续签可复用当前私钥，换钥和定时轮换传入空值生成新私钥
    pub fn server_with_key(&self, host: &str, previous_key: Option<&str>) -> Result<Identity> {
        let params = self.leaf(
            CertificateParams::new(vec![host.to_owned()])?,
            ExtendedKeyUsagePurpose::ServerAuth,
        )?;
        let expires_at = params.not_after.unix_timestamp();
        let key = match previous_key {
            Some(value) => KeyPair::from_pem(value)?,
            None => KeyPair::generate()?,
        };
        let leaf = params.signed_by(&key, &self.certificate, &self.key)?;
        Ok(Identity {
            chain: leaf.pem() + &self.chain,
            key: key.serialize_pem(),
            expires_at,
        })
    }

    pub fn device(&self, device: &str, csr: &str) -> Result<(String, i64)> {
        self.sign_device(device, CertificateSigningRequestParams::from_pem(csr)?)
    }

    /// 叶证书轮换须提交新的私钥所对应的公钥。
    pub fn renew_device(
        &self,
        device: &str,
        csr: &str,
        previous_chain: &str,
    ) -> Result<(String, i64)> {
        let csr = CertificateSigningRequestParams::from_pem(csr)?;
        let previous = certificates(previous_chain)?;
        let (_, leaf) =
            parse_x509_certificate(previous[0].as_ref()).map_err(|_| anyhow!("旧设备证书无效"))?;
        ensure!(
            csr.public_key.der_bytes() != leaf.public_key().subject_public_key.data.as_ref(),
            "轮换必须生成新的设备密钥"
        );
        self.sign_device(device, csr)
    }

    fn sign_device(
        &self,
        device: &str,
        mut csr: CertificateSigningRequestParams,
    ) -> Result<(String, i64)> {
        // 签发参数由服务器构造，避免复制申请方的 CA 权限或别名
        csr.params = self.leaf(named(device, 1), ExtendedKeyUsagePurpose::ClientAuth)?;
        let expires_at = csr.params.not_after.unix_timestamp();
        let leaf = csr.signed_by(&self.certificate, &self.key)?;
        Ok((leaf.pem() + &self.chain, expires_at))
    }
}

pub fn make_csr(key_pem: Option<&str>) -> Result<(String, String)> {
    let key = match key_pem {
        Some(key) => KeyPair::from_pem(key)?,
        None => KeyPair::generate()?,
    };
    let csr = named("device", 1).serialize_request(&key)?;
    Ok((key.serialize_pem(), csr.pem()?))
}

/// 本地提交新代次之前验证证书链、用途、有效期、私钥和证书有效期元数据。
pub fn verify_device(root: &str, identity: &Identity) -> Result<()> {
    let chain = certificates(&identity.chain)?;
    let (leaf, intermediates) = chain.split_first().context("缺少设备叶证书")?;
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots(root)?)).build()?;
    verifier.verify_client_cert(leaf, intermediates, UnixTime::now())?;
    let (_, parsed) =
        parse_x509_certificate(leaf.as_ref()).map_err(|_| anyhow!("设备叶证书无效"))?;
    ensure!(
        identity.expires_at == parsed.validity().not_after.timestamp(),
        "设备证书有效期与签发元数据不一致"
    );
    ensure!(
        KeyPair::from_pem(&identity.key)?.public_key_der() == parsed.public_key().raw,
        "设备证书与本地私钥不匹配"
    );
    Ok(())
}

pub fn server_tls(root: &str, identity: &Identity, enrollment: bool) -> Result<ServerConfig> {
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots(root)?));
    let verifier = if enrollment {
        verifier.allow_unauthenticated()
    } else {
        verifier
    }
    .build()?;
    let mut config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates(&identity.chain)?, key(&identity.key)?)?;
    config.send_tls13_tickets = 0;
    Ok(config)
}

pub fn client_tls(root: &str, identity: Option<&Identity>) -> Result<ClientConfig> {
    let builder = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots(root)?);
    let mut config = match identity {
        Some(id) => builder.with_client_auth_cert(certificates(&id.chain)?, key(&id.key)?)?,
        None => builder.with_no_client_auth(),
    };
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// 使用新文件写入并同步，调用者负责将完整文件原子重命名为正式代次
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("无法创建 {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_csr_and_private_key_round_trip() {
        let (key, csr) = make_csr(None).unwrap();
        let (_, same_csr) = make_csr(Some(&key)).unwrap();
        let parsed = CertificateSigningRequestParams::from_pem(&csr).unwrap();
        assert!(CertificateSigningRequestParams::from_pem(&same_csr).is_ok());
        assert!(parsed.params.extended_key_usages.is_empty());
        assert_ne!(fingerprint(csr.as_bytes()), fingerprint(key.as_bytes()));
    }
}
