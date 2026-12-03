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
use x509_parser::prelude::{X509Certificate, parse_x509_certificate};

const CERTIFICATE_CLOCK_SKEW_SECONDS: i64 = 120;

mod p2p_authority;
mod server_certificate;
mod trust_directory;
pub use server_certificate::{
    ServerCertificate, validate_server_leaf, verify_server, verify_server_at,
};
pub use trust_directory::{
    IssuedIntermediate, RootCaFiles, TrustStage, TrustStageResult, describe_trust,
    issue_intermediate, issue_successor, prepare_trust_stage, renewal_signer, verify_p2p_anchor,
};

#[derive(Deserialize, Serialize)]
pub struct Identity {
    pub chain: String,
    pub key: String,
    pub expires_at: i64,
}

/// 已通过签名验证的设备证书申请，可在查询与签发之间复用
pub struct DeviceCsr(CertificateSigningRequestParams);

impl DeviceCsr {
    pub fn parse(pem: &str) -> Result<Self> {
        Ok(Self(CertificateSigningRequestParams::from_pem(pem)?))
    }

    /// 同一公钥的多次 CSR 提交共享同一个摘要
    pub fn public_key_digest(&self) -> String {
        fingerprint(self.0.public_key.der_bytes())
    }
}

/// 签发后的证书链与从叶证书 DER 直接计算的指纹
pub struct IssuedDevice {
    pub chain: String,
    pub expires_at: i64,
    pub fingerprint: String,
}

pub struct Issuer {
    certificate: Certificate,
    key: KeyPair,
    chain: String,
    certificate_der: CertificateDer<'static>,
    not_before: OffsetDateTime,
    expires_at: i64,
    fingerprint: String,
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
    params.not_before = time - Duration::seconds(CERTIFICATE_CLOCK_SKEW_SECONDS);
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

fn named_ca(name: &str, days: i64, key: &KeyPair) -> CertificateParams {
    // 重叠信任包中，不同公钥的 CA 使用不同主题名称。
    named(
        &format!("{name} {}", fingerprint(&key.public_key_der())),
        days,
    )
}

fn issuer_params(key: &KeyPair) -> CertificateParams {
    let mut issuer = named_ca("Tunnel CA", 180, key);
    issuer.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    issuer.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    issuer.use_authority_key_identifier_extension = true;
    issuer
}

pub fn certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let certs = rustls_pemfile::certs(&mut BufReader::new(pem.as_bytes()))
        .collect::<std::io::Result<Vec<_>>>()?;
    ensure!(!certs.is_empty(), "没有可读取的证书");
    Ok(certs)
}

fn parse_certificate(bytes: &[u8]) -> Result<X509Certificate<'_>> {
    let (trailing, certificate) =
        parse_x509_certificate(bytes).map_err(|_| anyhow!("证书 DER 解码失败"))?;
    ensure!(trailing.is_empty(), "证书 DER 包含额外数据");
    Ok(certificate)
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
    /// 运行态签发链允许签发证书的最晚时间。
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }

    pub fn load(dir: &Path) -> Result<Self> {
        trust_directory::read(dir)?.into_issuer()
    }

    /// 校验已读取的部署材料，供首次发布前检查同一份输入快照。
    pub fn from_pem(root: &str, issuer: String, key: String) -> Result<Self> {
        trust_directory::Material::from_pem(root, issuer, key)?.into_issuer()
    }

    /// 网关用签发证书指纹比较磁盘叶证书和当前签发者的代次
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// 当前 Tunnel CA 的公开证书。
    pub fn certificate_pem(&self) -> &str {
        &self.chain
    }

    fn leaf(
        &self,
        mut params: CertificateParams,
        usage: ExtendedKeyUsagePurpose,
    ) -> Result<CertificateParams> {
        bounds(&mut params, 1);
        params.not_before = params.not_before.max(self.not_before);
        let expiry = params.not_after.unix_timestamp().min(self.expires_at);
        ensure!(expiry >= now() + 3600, "签发 CA 剩余有效期不足");
        params.not_after = OffsetDateTime::from_unix_timestamp(expiry)?;
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&rand::random::<[u8; 16]>()));
        params.extended_key_usages = vec![usage];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.use_authority_key_identifier_extension = true;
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

    pub fn device(&self, device: &str, csr: DeviceCsr) -> Result<IssuedDevice> {
        self.sign_device(device, csr.0)
    }

    /// 叶证书轮换须提交新的私钥所对应的公钥。
    pub fn renew_device(
        &self,
        device: &str,
        csr: DeviceCsr,
        previous_chain: &str,
    ) -> Result<IssuedDevice> {
        let previous = certificates(previous_chain)?;
        let leaf = parse_certificate(previous[0].as_ref()).context("旧设备证书无效")?;
        ensure!(
            csr.0.public_key.der_bytes() != leaf.public_key().subject_public_key.data.as_ref(),
            "轮换必须生成新的设备密钥"
        );
        self.sign_device(device, csr.0)
    }

    fn sign_device(
        &self,
        device: &str,
        mut csr: CertificateSigningRequestParams,
    ) -> Result<IssuedDevice> {
        // 签发参数由服务器构造，避免复制申请方的 CA 权限或别名
        csr.params = self.leaf(named(device, 1), ExtendedKeyUsagePurpose::ClientAuth)?;
        let expires_at = csr.params.not_after.unix_timestamp();
        let leaf = csr.signed_by(&self.certificate, &self.key)?;
        Ok(IssuedDevice {
            chain: leaf.pem() + &self.chain,
            expires_at,
            fingerprint: fingerprint(leaf.der().as_ref()),
        })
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
    let parsed = parse_certificate(leaf.as_ref()).context("设备叶证书无效")?;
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

/// 复验已登记设备证书链所依赖的根，设备私钥不参与服务端检查
pub fn verify_registered_device(root: &str, pem: &str) -> Result<()> {
    let chain = certificates(pem)?;
    let (leaf, intermediates) = chain.split_first().context("缺少设备叶证书")?;
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots(root)?)).build()?;
    verifier.verify_client_cert(leaf, intermediates, UnixTime::now())?;
    Ok(())
}

/// 读取已登记叶证书的签发时间，补回签发时预留的时钟偏差。
pub fn device_certificate_issued_at(pem: &str) -> Result<i64> {
    let leaf = rustls_pemfile::certs(&mut BufReader::new(pem.as_bytes()))
        .next()
        .context("缺少客户端叶证书")??;
    let certificate = parse_certificate(leaf.as_ref()).context("客户端叶证书无效")?;
    Ok(certificate.validity().not_before.timestamp() + CERTIFICATE_CLOCK_SKEW_SECONDS)
}

/// 读取设备叶证书内的到期时间，供本地 PEM 部署使用。
pub fn device_certificate_expires_at(pem: &str) -> Result<i64> {
    let leaf = rustls_pemfile::certs(&mut BufReader::new(pem.as_bytes()))
        .next()
        .context("缺少客户端叶证书")??;
    let certificate = parse_certificate(leaf.as_ref()).context("客户端叶证书无效")?;
    Ok(certificate.validity().not_after.timestamp())
}

pub fn server_tls(root: &str, identity: &Identity) -> Result<ServerConfig> {
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots(root)?)).build()?;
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
