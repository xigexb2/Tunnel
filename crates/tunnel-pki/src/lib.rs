#![forbid(unsafe_code)]

//! 根签发中间 CA，设备生成自己的私钥并提交 CSR

use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyUsagePurpose,
    PublicKeyData,
};
use rustls::{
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

mod compat_certificate;
pub mod frp_client;
mod p2p_authority;
mod pqc;
mod server_certificate;
mod tls;
mod trust_directory;
pub use compat_certificate::{
    generate_compat_server_certificate, public_certificate_pem, public_certificates,
    public_gateway_trust,
};
pub use pqc::{
    pqc_certificates, pqc_roots, validate_pqc_certificate, validate_pqc_chain,
    verify_pqc_certificate_signature,
};
pub use server_certificate::{
    ServerCertificate, validate_server_leaf, verify_server, verify_server_at,
};
pub use tls::{QUIC_CRYPTO_BUFFER_BYTES, client_tls, pqc_provider, quic_initial_suite, server_tls};
pub use trust_directory::{
    IssuedIntermediate, RootCaFiles, TrustMaterial, TrustStage, TrustStageResult, describe_trust,
    generate_root, issue_intermediate, issue_successor, prepare_trust_material,
    prepare_trust_stage, renewal_signer, verify_p2p_anchor,
};

/// 可用于握手的叶证书身份，包含必须在受保护位置保存的私钥
#[derive(Deserialize, Serialize)]
pub struct Identity {
    /// PEM 证书链，按叶证书到签发者排列
    pub chain: String,
    /// 与叶证书公钥对应的 PKCS #8 PEM 私钥
    pub key: String,
    /// 叶证书的到期时间，使用 Unix 秒
    pub expires_at: i64,
}

/// 已通过签名验证的设备证书申请，可在查询与签发之间复用
pub struct DeviceCsr(pqc::CsrPublicKey);

impl DeviceCsr {
    /// 校验 ML-DSA-87 申请的边界与持钥签名，保留签发所需的公钥
    pub fn parse(pem: &str) -> Result<Self> {
        Ok(Self(pqc::csr_public_key(pem)?))
    }

    /// 同一公钥的多次 CSR 提交共享同一个摘要
    pub fn public_key_digest(&self) -> String {
        fingerprint(self.0.der_bytes())
    }
}

/// 签发后的证书链与从叶证书 DER 直接计算的指纹
pub struct IssuedDevice {
    pub chain: String,
    pub expires_at: i64,
    pub fingerprint: String,
}

/// 持有经验证的 Tunnel CA 私钥和签发链有效期，用于签发网关及设备叶证书
pub struct Issuer {
    signing: rcgen::Issuer<'static, pqc::CertificateKey>,
    chain: String,
    certificate_der: CertificateDer<'static>,
    signing_root_has_name_constraints: bool,
    not_before: OffsetDateTime,
    expires_at: i64,
    fingerprint: String,
}

/// 生成 32 字节随机值，并用无填充 Base64URL 编码
pub fn random_secret() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

/// 计算输入字节的 SHA-256 摘要，并用无填充 Base64URL 编码
pub fn fingerprint(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(bytes))
}

/// 读取当前 UTC 时间，单位为 Unix 秒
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

fn named_ca(name: &str, days: i64, key: &pqc::CertificateKey) -> CertificateParams {
    // 重叠信任包中，不同公钥的 CA 使用不同主题名称。
    named(
        &format!("{name} {}", fingerprint(&key.subject_public_key_info())),
        days,
    )
}

fn issuer_params(key: &pqc::CertificateKey) -> CertificateParams {
    let mut issuer = named_ca("Tunnel CA", 180, key);
    issuer.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    issuer.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    issuer.use_authority_key_identifier_extension = true;
    issuer
}

/// 按 PEM 中的次序提取证书块，证书用法、算法和信任路径由调用方另行验证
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

impl Issuer {
    /// 运行态签发链允许签发证书的最晚时间。
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }

    /// 从部署目录加载一个中间 CA 和一至两个根，验证签名链与中间 CA 的私钥
    pub fn load(dir: &Path) -> Result<Self> {
        trust_directory::read(dir)?.into_issuer()
    }

    /// 校验已读取的部署材料，供首次发布前检查同一份输入快照。
    pub fn from_pem(root: &str, issuer: String, key: String) -> Result<Self> {
        trust_directory::Material::from_pem(root, issuer, zeroize::Zeroizing::new(key))?
            .into_issuer()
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

    /// 为指定 DNS 名称或 IP 地址生成新私钥并签发服务端叶证书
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
        let key = pqc::CertificateKey::new(previous_key)?;
        let leaf = params.signed_by(&key, &self.signing)?;
        Ok(Identity {
            chain: leaf.pem() + &self.chain,
            key: key.serialize_pem()?,
            expires_at,
        })
    }

    /// 使用已验证的申请公钥为指定设备签发客户端证书，由调用方确认设备授权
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
            csr.0.der_bytes() != leaf.public_key().subject_public_key.data.as_ref(),
            "轮换必须生成新的设备密钥"
        );
        self.sign_device(device, csr.0)
    }

    fn sign_device(&self, device: &str, public_key: pqc::CsrPublicKey) -> Result<IssuedDevice> {
        // 签发参数由服务器构造，避免复制申请方的 CA 权限或别名
        let params = self.leaf(named(device, 1), ExtendedKeyUsagePurpose::ClientAuth)?;
        let expires_at = params.not_after.unix_timestamp();
        let leaf = params.signed_by(&public_key, &self.signing)?;
        Ok(IssuedDevice {
            chain: leaf.pem() + &self.chain,
            expires_at,
            fingerprint: fingerprint(leaf.der().as_ref()),
        })
    }
}

/// 复用给定私钥或生成新钥，返回 PKCS #8 私钥与对应 CSR 的 PEM 文本
pub fn make_csr(key_pem: Option<&str>) -> Result<(String, String)> {
    let key = pqc::CertificateKey::new(key_pem)?;
    let csr = named("device", 1).serialize_request(&key)?;
    Ok((key.serialize_pem()?, csr.pem()?))
}

/// 本地提交新代次之前验证证书链、用途、有效期、私钥和证书有效期元数据。
pub fn verify_device(root: &str, identity: &Identity) -> Result<()> {
    let chain = pqc_certificates(&identity.chain)?;
    let (leaf, intermediates) = chain.split_first().context("缺少设备叶证书")?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(pqc_roots(root)?), pqc_provider())
            .build()?;
    verifier.verify_client_cert(leaf, intermediates, UnixTime::now())?;
    let parsed = parse_certificate(leaf.as_ref()).context("设备叶证书无效")?;
    ensure!(
        identity.expires_at == parsed.validity().not_after.timestamp(),
        "设备证书有效期与签发元数据不一致"
    );
    ensure!(
        pqc::CertificateKey::new(Some(&identity.key))?.subject_public_key_info()
            == parsed.public_key().raw,
        "设备证书与本地私钥不匹配"
    );
    Ok(())
}

/// 复验已登记设备证书链所依赖的根，设备私钥不参与服务端检查
pub fn verify_registered_device(root: &str, pem: &str) -> Result<()> {
    let chain = pqc_certificates(pem)?;
    let (leaf, intermediates) = chain.split_first().context("缺少设备叶证书")?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(pqc_roots(root)?), pqc_provider())
            .build()?;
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

/// 比较两张设备叶证书的主体。调用方须独立验证候选证书链和网关授权。
pub fn same_device_certificate_subject(previous: &str, candidate: &str) -> Result<bool> {
    let previous = pqc_certificates(previous)?;
    let candidate = pqc_certificates(candidate)?;
    let old = parse_certificate(previous.first().context("缺少已保存设备叶证书")?.as_ref())?;
    let new = parse_certificate(candidate.first().context("缺少候选设备叶证书")?.as_ref())?;
    Ok(old.subject().as_raw() == new.subject().as_raw())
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
        let parsed = DeviceCsr::parse(&csr).unwrap();
        let repeated = DeviceCsr::parse(&same_csr).unwrap();
        assert_eq!(parsed.public_key_digest(), repeated.public_key_digest());
        assert_ne!(fingerprint(csr.as_bytes()), fingerprint(key.as_bytes()));
    }
}
