//! 私有访问密钥仅以高熵随机值的摘要入库。

pub(crate) mod grants;

use crate::Database;
use anyhow::Result;
use sqlx::{Any, Transaction};
use subtle::ConstantTimeEq;
use tunnel_pki as pki;
use tunnel_protocol::valid_private_secret;

pub(super) const PRIVATE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS private_route_access (
    owner VARCHAR(40) NOT NULL,
    path VARCHAR(128) NOT NULL,
    digest VARCHAR(64) NOT NULL,
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner,path) REFERENCES account_routes(owner,path) ON DELETE CASCADE
);
"#;

impl Database {
    /// 与映射创建共用一个事务，密钥原值只返回本次调用。
    pub(super) async fn insert_private_access(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        path: &str,
    ) -> Result<String> {
        let secret = pki::random_secret();
        sqlx::query(&self.sql("INSERT INTO private_route_access(owner,path,digest) VALUES(?,?,?)"))
            .bind(owner)
            .bind(path)
            .bind(pki::fingerprint(secret.as_bytes()))
            .execute(&mut **tx)
            .await?;
        Ok(secret)
    }

    /// 调用方持有映射写锁，提交后撤销旧会话。
    pub async fn rotate_private_access(&self, owner: &str, path: &str) -> Result<Option<String>> {
        let secret = pki::random_secret();
        let count = sqlx::query(
            &self.sql("UPDATE private_route_access SET digest=? WHERE owner=? AND path=?"),
        )
        .bind(pki::fingerprint(secret.as_bytes()))
        .bind(owner)
        .bind(path)
        .execute(&mut *self.write_connection().await?)
        .await?
        .rows_affected();
        Ok((count == 1).then_some(secret))
    }
}

/// 调用方先依证书设备、归属与映射授权确定账号和路径。
pub async fn authorize_private(
    db: &Database,
    owner: &str,
    path: &str,
    secret: &str,
) -> Result<bool> {
    if !valid_private_secret(secret) {
        return Ok(false);
    }
    let digest: Option<String> = sqlx::query_scalar(
        &db.sql("SELECT digest FROM private_route_access WHERE owner=? AND path=?"),
    )
    .bind(owner)
    .bind(path)
    .fetch_optional(db.read_pool())
    .await?;
    let candidate = pki::fingerprint(secret.as_bytes());
    Ok(digest.is_some_and(|stored| bool::from(stored.as_bytes().ct_eq(candidate.as_bytes()))))
}
