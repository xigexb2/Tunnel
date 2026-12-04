//! 保留第 23 版迁移的原始语句，确保已有数据库可以按原校验值升级

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS rotation_verification (
    credential_id VARCHAR(43) PRIMARY KEY, last_step BIGINT NOT NULL
)";
