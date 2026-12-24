//! 公网域名由管理员授权，路由只能使用本账号登记的域名

use super::DomainCertificate;
use crate::{
    Database,
    repository::{native_read, native_transaction},
};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use std::net::Ipv4Addr;

/// 账号已登记的公网域名及其证书信息
#[derive(Serialize)]
pub struct PublicDomain {
    pub host: String,
    pub owner: String,
    pub certificate_id: Option<String>,
    pub certificate_name: Option<String>,
    pub certificate: Option<DomainCertificate>,
}

const DOMAIN_SELECT: &str = "SELECT d.host,d.owner,b.certificate_id,pc.name AS certificate_name,
            c.resource_id,c.fingerprint,c.expires_at,c.uploaded_at
    FROM public_domains d LEFT JOIN public_domain_certificates c
    ON c.host=d.host AND c.owner=d.owner
    LEFT JOIN public_certificate_domains b ON b.host=d.host AND b.owner=d.owner
    LEFT JOIN public_certificates pc ON pc.id=b.certificate_id AND pc.owner=d.owner";

macro_rules! domain_row {
    ($driver_row:ty, $text:ident) => {
        impl FromRow<'_, $driver_row> for PublicDomain {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                let host: String = row.$text("host")?;
                let fingerprint: Option<String> = row.$text("fingerprint")?;
                let certificate = fingerprint
                    .map(|fingerprint| -> sqlx::Result<_> {
                        Ok(DomainCertificate {
                            resource_id: row.$text("resource_id")?,
                            fingerprint,
                            expires_at: row.try_get("expires_at")?,
                            uploaded_at: row.try_get("uploaded_at")?,
                        })
                    })
                    .transpose()?;
                Ok(Self {
                    host,
                    owner: row.$text("owner")?,
                    certificate_id: row.$text("certificate_id")?,
                    certificate_name: row.$text("certificate_name")?,
                    certificate,
                })
            }
        }
    };
}

domain_row!(SqliteRow, try_get);
domain_row!(PgRow, try_get);
// MySQL 的二进制排序规则仍使用 UTF-8 文本解码。
domain_row!(MySqlRow, try_get_unchecked);

/// 域名比较使用 ASCII 大小写折叠，且接受 DNS 绝对名称的一个末尾点
pub fn normalize_public_host(host: &str) -> Result<String> {
    let host = host.strip_suffix('.').unwrap_or(host);
    ensure!(!host.is_empty() && host.len() <= 253, "域名长度无效");
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip.to_string());
    }
    let mut count = 0;
    for label in host.split('.') {
        count += 1;
        ensure!(
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
            "域名标签无效，国际化域名应使用 Punycode"
        );
    }
    ensure!(count <= 32, "域名标签数超过 32");
    Ok(host.to_ascii_lowercase())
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
    /// 列出可匹配实际主机名的域名登记候选
    pub async fn public_domain_candidates(&self, hosts: &[String]) -> Result<Vec<PublicDomain>> {
        ensure!(!hosts.is_empty() && hosts.len() <= 32, "域名候选数量无效");
        let args = vec!["?"; hosts.len()].join(",");
        let statement = format!("{DOMAIN_SELECT} WHERE d.host IN ({args})");
        let statement = self.adapt_sql(&statement);
        Ok(native_read!(self, pool, {
            let mut query = sqlx::query_as(sqlx::AssertSqlSafe(&*statement));
            for host in hosts {
                query = query.bind(host);
            }
            query.fetch_all(pool).await?
        }))
    }

    /// 精确查询已登记域名及绑定状态
    pub async fn public_domain(&self, host: &str) -> Result<Option<PublicDomain>> {
        let host = normalize_public_domain(host)?;
        Ok(self.public_domain_candidates(&[host]).await?.pop())
    }

    /// 查询指定账号持有的公网域名
    pub async fn public_domains(&self, owner: Option<&str>) -> Result<Vec<PublicDomain>> {
        let statement = if owner.is_some() {
            format!("{DOMAIN_SELECT} WHERE d.owner=? ORDER BY d.host LIMIT 500")
        } else {
            format!("{DOMAIN_SELECT} ORDER BY d.host LIMIT 500")
        };
        let statement = self.adapt_sql(&statement);
        Ok(native_read!(self, pool, {
            let mut query = sqlx::query_as(sqlx::AssertSqlSafe(&*statement));
            if let Some(owner) = owner {
                query = query.bind(owner);
            }
            query.fetch_all(pool).await?
        }))
    }

    /// 为 TLS 证书选择分页读取所有账号的域名归属与证书元数据
    pub async fn public_domains_after(&self, after: &str) -> Result<Vec<PublicDomain>> {
        let statement = format!("{DOMAIN_SELECT} WHERE d.host>? ORDER BY d.host LIMIT 256");
        let statement = self.adapt_sql(&statement);
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(after)
                .fetch_all(pool)
                .await?
        }))
    }

    /// 校验并登记公网域名，所有权以数据库唯一约束为准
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
            certificate_id: None,
            certificate_name: None,
            certificate: None,
        })
    }

    /// 变更域名或归属前释放关联的路由和证书，防止静默迁移接入权限。
    pub async fn update_public_domain(
        &self,
        previous: &PublicDomain,
        host: &str,
        owner: &str,
        certificate_id: Option<&str>,
    ) -> Result<bool> {
        let mut tx = self.begin_native_security_write(owner).await?;
        if !self
            .lock_acme_domain(&mut tx, &previous.host, &previous.owner)
            .await?
            || !self
                .clear_acme_for_domain_change(&mut tx, &previous.host, &previous.owner)
                .await?
        {
            return Ok(false);
        }
        if let Some(certificate_id) = certificate_id {
            let current = self.sql(
                "SELECT certificate_id FROM public_certificate_domains WHERE host=? AND owner=?",
            );
            let existing = native_transaction!(&mut tx, connection, {
                sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(&*current))
                    .bind(&previous.host)
                    .bind(&previous.owner)
                    .fetch_optional(&mut *connection)
                    .await?
            });
            let allowed = if existing.as_deref() == Some(certificate_id) {
                self.public_certificate_owner_tx(&mut tx, certificate_id, owner)
                    .await?
            } else {
                self.public_certificate_enabled_tx(&mut tx, certificate_id, owner)
                    .await?
            };
            if !allowed {
                return Ok(false);
            }
        }
        let clear_certificate =
            self.sql("DELETE FROM public_certificate_domains WHERE host=? AND owner=?");
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*clear_certificate))
                .bind(&previous.host)
                .bind(&previous.owner)
                .execute(&mut *connection)
                .await?;
        });
        let count_statement = self.native_count_sql("FROM public_domains WHERE owner=?");
        let update = self.sql(
            "UPDATE public_domains SET host=?,owner=? WHERE host=? AND owner=?
              AND EXISTS(SELECT 1 FROM accounts WHERE username=?)
              AND NOT EXISTS(SELECT 1 FROM public_routes WHERE host=?)
              AND NOT EXISTS(SELECT 1 FROM route_ingresses WHERE host=?)
              AND NOT EXISTS(SELECT 1 FROM public_domain_certificates WHERE host=?)",
        );
        let changed = native_transaction!(&mut tx, connection, {
            if owner != previous.owner {
                let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(&*count_statement))
                    .bind(owner)
                    .fetch_one(&mut *connection)
                    .await?;
                ensure!(count < 500, "账号最多登记 500 个域名");
            }
            let affected = sqlx::query(sqlx::AssertSqlSafe(&*update))
                .bind(host)
                .bind(owner)
                .bind(&previous.host)
                .bind(&previous.owner)
                .bind(owner)
                .bind(&previous.host)
                .bind(&previous.host)
                .bind(&previous.host)
                .execute(connection)
                .await?
                .rows_affected();
            affected == 1
        });
        if changed {
            if let Some(certificate_id) = certificate_id {
                let bind = self.sql(
                    "INSERT INTO public_certificate_domains(certificate_id,host,owner,is_primary) VALUES(?,?,?,0)",
                );
                native_transaction!(&mut tx, connection, {
                    sqlx::query(sqlx::AssertSqlSafe(&*bind))
                        .bind(certificate_id)
                        .bind(host)
                        .bind(owner)
                        .execute(&mut *connection)
                        .await?;
                });
            }
            tx.commit().await?;
        }
        Ok(changed)
    }

    /// 域名外键保留配置，释放授权前必须删除关联路由
    pub async fn delete_public_domain(&self, host: &str) -> Result<bool> {
        let Some(domain) = self.public_domain(host).await? else {
            return Ok(false);
        };
        let mut tx = self.begin_native_write().await?;
        if !self
            .lock_acme_domain(&mut tx, &domain.host, &domain.owner)
            .await?
            || !self
                .clear_acme_for_domain_change(&mut tx, &domain.host, &domain.owner)
                .await?
        {
            return Ok(false);
        }
        let statement = self.sql(
            "DELETE FROM public_domains WHERE host=? AND owner=?
             AND NOT EXISTS(SELECT 1 FROM public_certificate_domains
                            WHERE host=? AND owner=?)
             AND NOT EXISTS(SELECT 1 FROM public_domain_certificates
                            WHERE host=? AND owner=?)
             AND NOT EXISTS(SELECT 1 FROM public_domain_certificate_history
                            WHERE host=? AND owner=?)
             AND NOT EXISTS(SELECT 1 FROM public_routes WHERE host=? AND owner=?)
             AND NOT EXISTS(SELECT 1 FROM route_ingresses WHERE host=? AND owner=?)",
        );
        let deleted = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(&domain.host)
                .bind(&domain.owner)
                .bind(&domain.host)
                .bind(&domain.owner)
                .bind(&domain.host)
                .bind(&domain.owner)
                .bind(&domain.host)
                .bind(&domain.owner)
                .bind(&domain.host)
                .bind(&domain.owner)
                .bind(&domain.host)
                .bind(&domain.owner)
                .execute(connection)
                .await?
                .rows_affected()
                == 1
        });
        if deleted {
            tx.commit().await?;
        }
        Ok(deleted)
    }

    /// 检查指定域名是否仍被公网配置使用
    pub async fn public_domain_in_use(&self, host: &str) -> Result<bool> {
        let sql = self.sql(
            "SELECT host FROM public_domains WHERE host=?
             AND (EXISTS(SELECT 1 FROM public_routes WHERE host=public_domains.host)
                  OR EXISTS(SELECT 1 FROM route_ingresses WHERE host=public_domains.host))",
        );
        Ok(native_read!(self, pool, {
            let row = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(host)
                .fetch_optional(pool)
                .await?;
            row.is_some()
        }))
    }
}
