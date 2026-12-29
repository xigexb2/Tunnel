//! 域名续签与独立资源签发共用的订单校验和密钥封装。

use super::{IssueError, IssuedCertificate, worker::RETRY_SECS};
use tunnel_storage::{
    AcmeOptions, DeviceKeyCipher, DomainCertificate, DomainCertificateMaterial, next_renewal_at,
};

/// 原始私钥只在本次订单存活期间可用，每次发布均绑定目标作用域。
pub(super) struct ValidatedOrder {
    result: IssuedCertificate,
    fingerprint: String,
    expires_at: i64,
    uploaded_at: i64,
    pub(super) next: i64,
}

impl ValidatedOrder {
    /// 拒绝缺少、重复或额外的 SAN，并检查私钥算法和证书有效期。
    pub(super) fn new(
        primary: &str,
        options: &AcmeOptions,
        days: u16,
        result: IssuedCertificate,
    ) -> Result<Self, IssueError> {
        let (fingerprint, expires_at) = tunnel_gateway::validate_acme_certificate(
            primary,
            &options.additional_domains,
            result.certificate_pem.as_bytes(),
            result.private_key_pem.as_bytes(),
        )
        .map_err(|_| IssueError::Certificate)?;
        let uploaded_at = tunnel_pki::now();
        if expires_at <= uploaded_at.saturating_add(RETRY_SECS)
            || tunnel_gateway::business_key_algorithm(&result.private_key_pem)
                .map_err(|_| IssueError::Certificate)?
                != options.key_algorithm
        {
            return Err(IssueError::Certificate);
        }
        let mut next = next_renewal_at(uploaded_at, expires_at, days);
        if !options.disable_ari
            && let Some(suggested) = result.suggested_renewal_at
            && suggested > uploaded_at.saturating_add(RETRY_SECS)
        {
            next = next.min(suggested);
        }
        Ok(Self {
            result,
            fingerprint,
            expires_at,
            uploaded_at,
            next,
        })
    }

    /// 域名可由通配 SAN 覆盖，必须使用 TLS 实际校验规则判断。
    pub(super) fn check_host(&self, host: &str) -> Result<(), IssueError> {
        tunnel_gateway::validate_uploaded_certificate(
            host,
            self.result.certificate_pem.as_bytes(),
            self.result.private_key_pem.as_bytes(),
        )
        .map(|_| ())
        .map_err(|_| IssueError::Certificate)
    }

    pub(super) fn seal(
        &self,
        cipher: &DeviceKeyCipher,
        owner: &str,
        scope: &str,
        resource_id: String,
    ) -> Result<(DomainCertificate, DomainCertificateMaterial), IssueError> {
        let sealed_key = cipher
            .seal_domain_key(
                owner,
                scope,
                &self.fingerprint,
                &self.result.private_key_pem,
            )
            .map_err(|_| IssueError::Unavailable)?;
        let certificate = DomainCertificate {
            resource_id,
            fingerprint: self.fingerprint.clone(),
            expires_at: self.expires_at,
            uploaded_at: self.uploaded_at,
        };
        let material = DomainCertificateMaterial {
            certificate_pem: self.result.certificate_pem.clone(),
            sealed_key,
        };
        Ok((certificate, material))
    }
}
