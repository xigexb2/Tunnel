//! 将首次部署的材料目录及指纹绑定到唯一数据库实例

use anyhow::{Result, ensure};
use sqlx::FromRow;

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS managed_bootstrap (
    id BIGINT PRIMARY KEY CHECK(id=1),
    installation_id VARCHAR(64) NOT NULL,
    database_nonce VARCHAR(64) NOT NULL,
    material_digest VARCHAR(64)
);
"#;

/// 指纹为空时，持有相同实例标识的部署可以继续初始化
#[derive(FromRow)]
pub struct BootstrapBinding {
    pub installation_id: String,
    pub database_nonce: String,
    pub material_digest: Option<String>,
}

impl BootstrapBinding {
    /// 验证数据库绑定号属于当前部署，成功时交还原始绑定记录
    pub(crate) fn verify_installation(self, expected: &str) -> Result<Self> {
        ensure!(
            self.installation_id == expected,
            "数据库已关联其他部署材料，请使用原数据卷和配置"
        );
        Ok(self)
    }
}
