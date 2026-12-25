//! 独立公网证书资源的数据库结构。

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS public_certificates (
    id VARCHAR(64) PRIMARY KEY, owner VARCHAR(40) NOT NULL,
    name VARCHAR(128) NOT NULL, source VARCHAR(24) NOT NULL,
    enabled BIGINT NOT NULL DEFAULT 1,
    fingerprint VARCHAR(64), expires_at BIGINT, uploaded_at BIGINT,
    algorithm VARCHAR(16), status VARCHAR(16) NOT NULL, revision BIGINT NOT NULL DEFAULT 1,
    issuance_provider VARCHAR(16), issuance_enabled BIGINT NOT NULL DEFAULT 0,
    issuance_email VARCHAR(254), issuance_dns_provider VARCHAR(32),
    issuance_sealed_credentials TEXT, issuance_revision BIGINT NOT NULL DEFAULT 0,
    FOREIGN KEY(owner) REFERENCES accounts(username)
);
CREATE TABLE IF NOT EXISTS public_certificate_domains (
    certificate_id VARCHAR(64) NOT NULL, host VARCHAR(253) NOT NULL,
    owner VARCHAR(40) NOT NULL, is_primary BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY(certificate_id,host), UNIQUE(host,owner),
    FOREIGN KEY(certificate_id) REFERENCES public_certificates(id) ON DELETE CASCADE,
    FOREIGN KEY(host,owner) REFERENCES public_domains(host,owner) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS public_certificate_history (
    certificate_id VARCHAR(64) NOT NULL, replacement_order BIGINT NOT NULL CHECK(replacement_order>0),
    fingerprint VARCHAR(64) NOT NULL, expires_at BIGINT NOT NULL, uploaded_at BIGINT NOT NULL,
    PRIMARY KEY(certificate_id,replacement_order),
    UNIQUE(certificate_id,fingerprint),
    FOREIGN KEY(certificate_id) REFERENCES public_certificates(id) ON DELETE CASCADE
);
CREATE INDEX public_certificate_domains_host ON public_certificate_domains(host,owner);
CREATE INDEX public_certificate_history_recent ON public_certificate_history(certificate_id,replacement_order);
"#;
