//! 为已授权 XTCP 会话签发用途隔离的短期证书

use super::{Issuer, now};
use anyhow::{Context, Result, ensure};
use rcgen::{
    CertificateParams, CertificateSigningRequestParams, ExtendedKeyUsagePurpose, KeyUsagePurpose,
    SanType,
};
use time::{Duration, OffsetDateTime};

impl Issuer {
    /// 信令将部署根签署的当前中间 CA 绑定到本次直连。
    pub fn p2p_trust_anchor(&self) -> &[u8] {
        self.certificate_der.as_ref()
    }

    pub fn issue_p2p(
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
        params.not_before = (OffsetDateTime::from_unix_timestamp(timestamp)?
            - Duration::minutes(1))
        .max(self.not_before);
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
