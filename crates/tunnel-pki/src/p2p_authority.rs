//! 为已授权 XTCP 会话签发用途隔离的短期证书

use super::{Issuer, now, pqc};
use anyhow::{Context, Result, ensure};
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyUsagePurpose, SanType};
use time::{Duration, OffsetDateTime};

impl Issuer {
    /// 信令将部署根签署的当前中间 CA 绑定到本次直连。
    pub fn p2p_trust_anchor(&self) -> Result<&[u8]> {
        // 网关同样检查签发根，覆盖只部署了 Tunnel CA 的客户端。
        ensure!(
            !self.signing_root_has_name_constraints,
            "XTCP 直连无法保留部署根的名称约束"
        );
        Ok(self.certificate_der.as_ref())
    }

    /// 按已授权访问的参数签发绑定访问编号、设备和角色的 DER 叶证书
    ///
    /// `limit` 使用 Unix 秒，必须晚于当前时间并处于签发链有效期内
    pub fn issue_p2p(
        &self,
        request: &str,
        device: &str,
        access: &str,
        provider: bool,
        limit: i64,
    ) -> Result<Vec<u8>> {
        let public_key = pqc::csr_public_key(request).context("验证 XTCP CSR")?;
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
        let issued = params.signed_by(&public_key, &self.signing)?;
        Ok(issued.der().as_ref().to_vec())
    }
}
