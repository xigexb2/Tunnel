//! 公网域名由管理员授权，路由只能使用本账号登记的域名

use super::normalize_public_host;
use crate::{
    Database,
    repository::{native_read, native_transaction, native_write},
    write_queue::Lane,
};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use std::net::Ipv4Addr;

#[derive(Serialize)]
pub struct PublicDomain {
    pub host: String,
    pub owner: String,
}

macro_rules! domain_row {
    ($driver_row:ty, $text:ident) => {
        impl FromRow<'_, $driver_row> for PublicDomain {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                Ok(Self {
                    host: row.$text("host")?,
                    owner: row.$text("owner")?,
                })
            }
        }
    };
}

domain_row!(SqliteRow, try_get);
domain_row!(PgRow, try_get);
// MySQL 的二进制排序规则仍使用 UTF-8 文本解码。
domain_row!(MySqlRow, try_get_unchecked);

/// 通配记录至少包含两级可控域名
pub fn normalize_public_domain(domain: &str) -> Result<String> {
    if let Some(suffix) = domain.strip_prefix("*.") {
        let suffix = normalize_public_host(suffix)?;
        ensure!(
            suffix.contains('.') && suffix.len() <= 251 && suffix.parse::<Ipv4Addr>().is_err(),
            "通配域名必须包含至少两级非 IP 域名"
        );
        Ok(format!("*.{suffix}"))
    } else {
        normalize_public_host(domain)
    }
}

impl Database {
    pub async fn public_domain_candidates(&self, hosts: &[String]) -> Result<Vec<PublicDomain>> {
        ensure!(!hosts.is_empty() && hosts.len() <= 32, "域名候选数量无效");
        let args = vec!["?"; hosts.len()].join(",");
        let statement = format!("SELECT host,owner FROM public_domains WHERE host IN ({args})");
        let statement = self.adapt_sql(&statement);
        Ok(native_read!(self, pool, {
            let mut query = sqlx::query_as(sqlx::AssertSqlSafe(&*statement));
            for host in hosts {
                query = query.bind(host);
            }
            query.fetch_all(pool).await?
        }))
    }

    pub async fn public_domains(&self, owner: Option<&str>) -> Result<Vec<PublicDomain>> {
        Ok(native_read!(self, pool, {
            if let Some(owner) = owner {
                let statement = self.sql(
                    "SELECT host,owner FROM public_domains WHERE owner=? ORDER BY host LIMIT 500",
                );
                sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                    .bind(owner)
                    .fetch_all(pool)
                    .await?
            } else {
                sqlx::query_as("SELECT host,owner FROM public_domains ORDER BY host LIMIT 500")
                    .fetch_all(pool)
                    .await?
            }
        }))
    }

    pub async fn create_public_domain(&self, host: &str, owner: &str) -> Result<PublicDomain> {
        let host = normalize_public_domain(host)?;
        let mut tx = self.begin_native_security_write(owner).await?;
        let count_statement = self.native_count_sql("FROM public_domains WHERE owner=?");
        let insert_statement = self.sql(
            "INSERT INTO public_domains(host,owner) SELECT ?,username FROM accounts WHERE username=?",
        );
        let affected = native_transaction!(&mut tx, connection, {
            let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(&*count_statement))
                .bind(owner)
                .fetch_one(&mut *connection)
                .await?;
            ensure!(count < 500, "账号最多登记 500 个域名");
            sqlx::query(sqlx::AssertSqlSafe(&*insert_statement))
                .bind(&host)
                .bind(owner)
                .execute(connection)
                .await?
                .rows_affected()
        });
        ensure!(affected == 1, "目标账号不存在");
        tx.commit().await?;
        Ok(PublicDomain {
            host,
            owner: owner.to_owned(),
        })
    }

    /// 域名外键保留配置，释放授权前必须删除关联路由
    pub async fn delete_public_domain(&self, host: &str) -> Result<bool> {
        let host = normalize_public_domain(host)?;
        let statement = self.sql("DELETE FROM public_domains WHERE host=?");
        native_write!(self, Lane::Management, connection, {
            Ok(sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(host)
                .execute(connection)
                .await?
                .rows_affected()
                == 1)
        })
    }
}
