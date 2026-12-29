//! DNS 服务商凭据由账号集中管理，动态 DNS 和证书签发只引用编号。

use crate::write_queue::Lane;
use crate::{DomainAcmeProvider, NativeTransaction, repository::native_transaction};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};

// 与已有的 Base64 密文区分，读取旧配置时不得将密文作为编号返回。
const REFERENCE: &str = "dns-ref:";

/// 从签发配置中提取共享凭据编号，不暴露旧密文。
pub fn acme_credential_id(value: &str) -> Option<&str> {
    value.strip_prefix(REFERENCE).filter(|id| {
        (1..=96).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    })
}

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS ddns_provider_credentials (
    owner VARCHAR(40) NOT NULL,
    credential_id VARCHAR(96) NOT NULL,
    provider VARCHAR(32) NOT NULL,
    sealed TEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY(owner,credential_id),
    FOREIGN KEY(owner) REFERENCES accounts(username) ON DELETE CASCADE
);
"#;

#[derive(Clone, Debug, Serialize)]
pub struct DdnsCredentialRow {
    pub credential_id: String,
    pub provider: String,
    pub revision: String,
    pub updated_at: i64,
}

#[derive(Clone, Debug)]
pub struct DdnsCredentialSecret {
    pub credential_id: String,
    pub provider: String,
    pub sealed: String,
    pub revision: i64,
    pub updated_at: i64,
}

struct StoredCredential {
    credential_id: String,
    provider: String,
    sealed: String,
    revision: i64,
    updated_at: i64,
}

macro_rules! rows {
    ($ty:ty) => {
        impl<'r> FromRow<'r, $ty> for StoredCredential {
            fn from_row(row: &'r $ty) -> sqlx::Result<Self> {
                Ok(Self {
                    credential_id: row.try_get_unchecked("credential_id")?,
                    provider: row.try_get_unchecked("provider")?,
                    sealed: row.try_get_unchecked("sealed")?,
                    revision: row.try_get("revision")?,
                    updated_at: row.try_get("updated_at")?,
                })
            }
        }
    };
}

rows!(SqliteRow);
rows!(PgRow);
rows!(MySqlRow);

impl StoredCredential {
    fn public(self) -> DdnsCredentialRow {
        DdnsCredentialRow {
            credential_id: self.credential_id,
            provider: self.provider,
            revision: self.revision.to_string(),
            updated_at: self.updated_at,
        }
    }

    fn secret(self) -> DdnsCredentialSecret {
        DdnsCredentialSecret {
            credential_id: self.credential_id,
            provider: self.provider,
            sealed: self.sealed,
            revision: self.revision,
            updated_at: self.updated_at,
        }
    }
}

impl crate::Database {
    /// 只列出凭据元数据，绝不把密文返回管理 API。
    pub async fn ddns_credentials(&self, owner: &str) -> Result<Vec<DdnsCredentialRow>> {
        let sql = self.sql(
            "SELECT credential_id,provider,sealed,revision,updated_at \
             FROM ddns_provider_credentials WHERE owner=? ORDER BY credential_id",
        );
        let rows: Vec<StoredCredential> = crate::repository::native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .fetch_all(pool)
                .await?
        });
        Ok(rows.into_iter().map(StoredCredential::public).collect())
    }

    /// 读取服务端调度器所需的密文，调用方解封后必须尽快释放明文。
    pub async fn ddns_credential(
        &self,
        owner: &str,
        credential_id: &str,
    ) -> Result<Option<DdnsCredentialSecret>> {
        let sql = self.sql(
            "SELECT credential_id,provider,sealed,revision,updated_at \
             FROM ddns_provider_credentials WHERE owner=? AND credential_id=?",
        );
        let row: Option<StoredCredential> = crate::repository::native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(credential_id)
                .fetch_optional(pool)
                .await?
        });
        Ok(row.map(StoredCredential::secret))
    }

    /// 以版本条件替换凭据，避免旧控制台覆盖新密钥。
    pub async fn save_ddns_credential(
        &self,
        owner: &str,
        credential_id: &str,
        provider: &str,
        sealed: &str,
        expected_revision: i64,
        updated_at: i64,
    ) -> Result<Option<DdnsCredentialRow>> {
        ensure!(
            !owner.is_empty() && !credential_id.is_empty(),
            "DDNS 凭据标识无效"
        );
        ensure!(
            !provider.is_empty() && provider.len() <= 32,
            "DDNS 服务商无效"
        );
        ensure!(
            (0..i64::MAX).contains(&expected_revision),
            "DNS 凭据版本无效"
        );
        let next = expected_revision + 1;
        // 新增依赖唯一键，替换依赖条件更新。检查与写入在同一条语句内完成。
        let changed = crate::repository::native_write!(self, Lane::Management, connection, {
            if expected_revision == 0 {
                let result = sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "INSERT INTO ddns_provider_credentials(owner,credential_id,provider,sealed,revision,updated_at) VALUES(?,?,?,?,?,?)",
                )))
                .bind(owner)
                .bind(credential_id)
                .bind(provider)
                .bind(sealed)
                .bind(next)
                .bind(updated_at)
                .execute(connection)
                .await;
                match result {
                    Ok(result) => Ok(result.rows_affected() == 1),
                    Err(sqlx::Error::Database(error)) if error.is_unique_violation() => Ok(false),
                    Err(error) => Err(error.into()),
                }
            } else {
                let result = sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "UPDATE ddns_provider_credentials SET sealed=?,revision=?,updated_at=? WHERE owner=? AND credential_id=? AND provider=? AND revision=?",
                )))
                .bind(sealed)
                .bind(next)
                .bind(updated_at)
                .bind(owner)
                .bind(credential_id)
                .bind(provider)
                .bind(expected_revision)
                .execute(connection)
                .await?;
                Ok(result.rows_affected() == 1)
            }
        })?;
        if !changed {
            return Ok(None);
        }
        Ok(Some(DdnsCredentialRow {
            credential_id: credential_id.to_owned(),
            provider: provider.to_owned(),
            revision: next.to_string(),
            updated_at,
        }))
    }

    /// 调用方已锁定所属账号，在同一事务复核引用，防止保存前凭据被删除或替换。
    pub(crate) async fn dns_reference(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        id: &str,
        provider: DomainAcmeProvider,
    ) -> Result<Option<String>> {
        let reference = format!("{REFERENCE}{id}");
        if acme_credential_id(&reference).is_none() || provider == DomainAcmeProvider::Http01 {
            return Ok(None);
        }
        let sql = self.sql(
            "SELECT credential_id,provider FROM ddns_provider_credentials WHERE owner=? AND credential_id=?",
        );
        let found = native_transaction!(tx, connection, {
            let row = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(id)
                .fetch_optional(connection)
                .await?;
            row.map(|row| {
                Ok::<_, sqlx::Error>((
                    row.try_get_unchecked::<String, _>("credential_id")?,
                    row.try_get_unchecked::<String, _>("provider")?,
                ))
            })
            .transpose()?
        });
        let expected = match provider {
            DomainAcmeProvider::Alidns => "ali_dns",
            other => other.as_str(),
        };
        Ok(found
            .filter(|(key, name)| key == id && name == expected)
            .map(|_| reference))
    }

    /// 与修改签发策略共用账号锁。仍被引用时返回 None，包括已停用的策略。
    pub async fn delete_ddns_credential(
        &self,
        owner: &str,
        credential_id: &str,
    ) -> Result<Option<bool>> {
        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_owner(&mut tx, owner).await? {
            return Ok(Some(false));
        }
        let reference = format!("{REFERENCE}{credential_id}");
        let used = self.sql(
            "SELECT 1 FROM public_certificates WHERE owner=? AND issuance_sealed_credentials=?
             UNION ALL SELECT 1 FROM public_domain_acme_policies WHERE owner=? AND sealed_credentials=? LIMIT 1",
        );
        let linked = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*used))
                .bind(owner)
                .bind(&reference)
                .bind(owner)
                .bind(&reference)
                .fetch_optional(connection)
                .await?
                .is_some()
        });
        if linked {
            return Ok(None);
        }
        let sql =
            self.sql("DELETE FROM ddns_provider_credentials WHERE owner=? AND credential_id=?");
        let deleted = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(credential_id)
                .execute(connection)
                .await?
                .rows_affected()
                == 1
        });
        tx.commit().await?;
        Ok(Some(deleted))
    }
}
