//! 公网域名由管理员授权，路由只能使用本账号登记的域名

use super::normalize_public_host;
use crate::Database;
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::FromRow;
use std::net::Ipv4Addr;

#[derive(FromRow, Serialize)]
pub struct PublicDomain {
    pub host: String,
    pub owner: String,
}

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
        let mut query = sqlx::query_as(&statement);
        for host in hosts {
            query = query.bind(host);
        }
        Ok(query.fetch_all(self.read_pool()).await?)
    }

    pub async fn public_domains(&self, owner: Option<&str>) -> Result<Vec<PublicDomain>> {
        if let Some(owner) = owner {
            Ok(sqlx::query_as(&self.sql(
                "SELECT host,owner FROM public_domains WHERE owner=? ORDER BY host LIMIT 500",
            ))
            .bind(owner)
            .fetch_all(self.read_pool())
            .await?)
        } else {
            Ok(
                sqlx::query_as("SELECT host,owner FROM public_domains ORDER BY host LIMIT 500")
                    .fetch_all(self.read_pool())
                    .await?,
            )
        }
    }

    pub async fn create_public_domain(&self, host: &str, owner: &str) -> Result<PublicDomain> {
        let host = normalize_public_domain(host)?;
        let count: i64 =
            sqlx::query_scalar(&self.sql("SELECT COUNT(*) FROM public_domains WHERE owner=?"))
                .bind(owner)
                .fetch_one(self.read_pool())
                .await?;
        ensure!(count < 500, "账号最多登记 500 个域名");
        let affected = sqlx::query(&self.sql(
            "INSERT INTO public_domains(host,owner) SELECT ?,username FROM accounts WHERE username=?",
        )).bind(&host).bind(owner).execute(&mut *self.write_connection().await?).await?.rows_affected();
        ensure!(affected == 1, "目标账号不存在");
        Ok(PublicDomain {
            host,
            owner: owner.to_owned(),
        })
    }

    /// 域名外键保留配置，释放授权前必须删除关联路由
    pub async fn delete_public_domain(&self, host: &str) -> Result<bool> {
        let host = normalize_public_domain(host)?;
        Ok(
            sqlx::query(&self.sql("DELETE FROM public_domains WHERE host=?"))
                .bind(host)
                .execute(&mut *self.write_connection().await?)
                .await?
                .rows_affected()
                == 1,
        )
    }
}
