//! 将已提交的托管材料代次绑定到唯一数据库安装

use sqlx::FromRow;

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS managed_bootstrap (
    id BIGINT PRIMARY KEY CHECK(id=1),
    installation_id VARCHAR(64) NOT NULL,
    database_nonce VARCHAR(64) NOT NULL,
    material_digest VARCHAR(64)
);
"#;

/// 安装标识、绑定随机数与已提交材料的摘要
#[derive(FromRow)]
pub struct BootstrapBinding {
    pub installation_id: String,
    pub database_nonce: String,
    pub material_digest: Option<String>,
}
