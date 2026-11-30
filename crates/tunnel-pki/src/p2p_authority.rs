//! 为已授权 XTCP 会话签发用途隔离的短期证书

use super::{certificates, named_ca, now, write_new};
use anyhow::{Context, Result, anyhow, ensure};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use std::{fs, io::ErrorKind, path::Path};
use time::{Duration, OffsetDateTime};
use x509_parser::prelude::parse_x509_certificate;

pub struct P2pAuthority {
    key: KeyPair,
    certificate: Certificate,
    root: Vec<u8>,
    expires_at: i64,
}

impl P2pAuthority {
    pub fn open(data: &Path) -> Result<Self> {
        let path = data.join("p2p-authority.pem");
        match fs::metadata(&path) {
            Ok(_) => return Self::load(&path),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let key = KeyPair::generate()?;
        let mut params = named_ca("xigexb P2P Authority", 180, &key);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let certificate = params.self_signed(&key)?;
        let temporary = data.join(format!(".p2p-authority-{}", super::random_secret()));
        write_new(
            &temporary,
            format!("{}{}", certificate.pem(), key.serialize_pem()).as_bytes(),
        )?;
        let result = fs::hard_link(&temporary, &path);
        let removed = fs::remove_file(&temporary);
        match result {
            Ok(()) => {
                #[cfg(unix)]
                fs::File::open(data)?.sync_all()?;
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        removed?;
        Self::load(&path)
    }

    fn load(path: &Path) -> Result<Self> {
        let metadata = fs::symlink_metadata(path)?;
        ensure!(
            metadata.is_file() && metadata.len() <= 16 * 1024,
            "XTCP 签发材料无效"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                metadata.permissions().mode() & 0o077 == 0,
                "XTCP 签发材料只能由运行账号访问"
            );
        }
        let bundle = fs::read_to_string(path).context("读取 XTCP 签发材料")?;
        let roots = certificates(&bundle)?;
        ensure!(roots.len() == 1, "XTCP 签发材料只能包含一个根");
        let root = roots[0].clone();
        let (_, parsed) =
            parse_x509_certificate(root.as_ref()).map_err(|_| anyhow!("XTCP 签发证书格式无效"))?;
        let key_pem = bundle
            .find("-----BEGIN PRIVATE KEY-----")
            .context("XTCP 签发材料缺少 PKCS 8 私钥")?;
        let key = KeyPair::from_pem(&bundle[key_pem..])?;
        ensure!(
            parsed.is_ca()
                && parsed.subject() == parsed.issuer()
                && parsed.verify_signature(None).is_ok()
                && parsed.validity().is_valid()
                && parsed.public_key().raw == key.public_key_der()
                && parsed.subject().iter_common_name().any(|field| {
                    field
                        .as_str()
                        .is_ok_and(|name| name.starts_with("xigexb P2P Authority "))
                }),
            "XTCP 签发证书与私钥不对应或已失效"
        );
        let expires_at = parsed.validity().not_after.timestamp();
        let params = CertificateParams::from_ca_cert_der(&root)?;
        let certificate = params.self_signed(&key)?;
        Ok(Self {
            root: root.as_ref().to_vec(),
            expires_at,
            key,
            certificate,
        })
    }

    pub fn root(&self) -> &[u8] {
        &self.root
    }

    pub fn issue(
        &self,
        request: &str,
        device: &str,
        access: &str,
        provider: bool,
        limit: i64,
    ) -> Result<Vec<u8>> {
        ensure!(request.len() <= 2048, "XTCP 签发请求过大");
        let mut request =
            CertificateSigningRequestParams::from_pem(request).context("验证 XTCP CSR")?;
        let timestamp = now();
        ensure!(limit > timestamp, "XTCP 签发授权已过期");
        ensure!(limit <= self.expires_at, "XTCP 签发 CA 剩余有效期不足");
        let role = if provider { "provider" } else { "visitor" };
        let mut params = CertificateParams::new(vec!["p2p.invalid".into()])?;
        params.subject_alt_names.push(SanType::URI(
            format!("urn:xigexb:p2p:{access}:{device}:{role}").try_into()?,
        ));
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, device);
        params.not_before = OffsetDateTime::from_unix_timestamp(timestamp)? - Duration::minutes(1);
        params.not_after = OffsetDateTime::from_unix_timestamp(limit)?;
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&rand::random::<[u8; 16]>()));
        params.extended_key_usages = vec![if provider {
            ExtendedKeyUsagePurpose::ServerAuth
        } else {
            ExtendedKeyUsagePurpose::ClientAuth
        }];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        request.params = params;
        let issued = request.signed_by(&self.certificate, &self.key)?;
        Ok(issued.der().as_ref().to_vec())
    }
}
