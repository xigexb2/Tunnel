//! 多域名续签按账号和域名顺序加锁，只有启用的策略占用各域名的签发权。

use super::{AcmeOptions, DomainCertificate, DomainCertificateMaterial, next_renewal_at};
use crate::{Backend, Database, NativeTransaction, repository::native_transaction};
use anyhow::{Result, ensure};
use sqlx::Row;
use std::collections::HashSet;

impl Database {
    /// 手动换证可能使各成员有效期不同，整组必须按最早的续签窗口调度。
    /// 一次查询全部成员，缺证立即申请，复用私钥则单独检查主域名是否有证书。
    pub(super) async fn group_renewal_at(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        host: &str,
        options: &AcmeOptions,
        days: u16,
        stamp: i64,
    ) -> Result<(i64, bool)> {
        let count = options.additional_domains.len() + 1;
        ensure!(count <= 100, "同一张证书最多包含 100 个域名");
        let slots = vec!["?"; count].join(",");
        let select = format!(
            "SELECT host,uploaded_at,expires_at FROM public_domain_certificates
             WHERE owner=? AND host IN ({slots})"
        );
        let select = self.adapt_sql(&select);
        let certificates = native_transaction!(tx, connection, {
            let mut query = sqlx::query(sqlx::AssertSqlSafe(&*select))
                .bind(owner)
                .bind(host);
            for member in &options.additional_domains {
                query = query.bind(member);
            }
            query
                .fetch_all(connection)
                .await?
                .into_iter()
                .map(|row| {
                    Ok((
                        row.try_get_unchecked::<String, _>("host")?,
                        row.try_get::<i64, _>("uploaded_at")?,
                        row.try_get::<i64, _>("expires_at")?,
                    ))
                })
                .collect::<sqlx::Result<Vec<_>>>()?
        });
        let primary = certificates.iter().any(|(name, _, _)| name == host);
        let next = if certificates.len() == count {
            certificates
                .into_iter()
                .map(|(_, uploaded, expires)| next_renewal_at(uploaded, expires, days))
                .min()
                .unwrap_or(stamp)
                .max(stamp)
        } else {
            stamp
        };
        Ok((next, primary))
    }

    /// 单账号内的策略改组、换证及删除先串行化，避免手工更新附加域名与整组发布互相等待。
    pub(crate) async fn lock_acme_owner(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
    ) -> Result<bool> {
        let statement = self.sql(match self.backend {
            Backend::Sqlite => "SELECT 1 FROM accounts WHERE username=?",
            _ => "SELECT 1 FROM accounts WHERE username=? FOR UPDATE",
        });
        Ok(native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .fetch_optional(connection)
                .await?
                .is_some()
        }))
    }

    /// 保存域名策略和发布签发结果时，各成员须属于同一账号且未绑定独立证书。
    pub(super) async fn lock_acme_group(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        host: &str,
        options: &AcmeOptions,
    ) -> Result<bool> {
        if !self.lock_acme_owner(tx, owner).await? {
            return Ok(false);
        }
        let names =
            std::iter::once(host).chain(options.additional_domains.iter().map(String::as_str));
        let slots = vec!["?"; options.additional_domains.len() + 1].join(",");
        let lock = if matches!(self.backend, Backend::Sqlite) {
            ""
        } else {
            " FOR UPDATE"
        };
        let sql = format!(
            "SELECT d.host FROM public_domains d WHERE d.owner=? AND d.host IN ({slots})
             AND NOT EXISTS(SELECT 1 FROM public_certificate_domains b
                            WHERE b.host=d.host AND b.owner=d.owner)
             ORDER BY d.host{lock}"
        );
        let sql = self.adapt_sql(&sql);
        let found = native_transaction!(tx, connection, {
            let mut query = sqlx::query(sqlx::AssertSqlSafe(&*sql)).bind(owner);
            for name in names {
                query = query.bind(name);
            }
            query.fetch_all(connection).await?.len()
        });
        Ok(found == options.additional_domains.len() + 1)
    }

    /// 按名称主键登记排他关系。遇到归属或唯一性冲突时由上层整体回滚。
    pub(super) async fn save_acme_members(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        host: &str,
        options: Option<&AcmeOptions>,
    ) -> Result<bool> {
        let delete =
            self.sql("DELETE FROM public_domain_acme_members WHERE policy_host=? AND owner=?");
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*delete))
                .bind(host)
                .bind(owner)
                .execute(connection)
                .await?;
        });
        let Some(options) = options else {
            return Ok(true);
        };
        let slots = vec!["(?,?,?)"; options.additional_domains.len() + 1].join(",");
        let statement =
            format!("INSERT INTO public_domain_acme_members(host,owner,policy_host) VALUES{slots}");
        let statement = self.adapt_sql(&statement);
        let inserted = native_transaction!(tx, connection, {
            let mut query = sqlx::query(sqlx::AssertSqlSafe(&*statement));
            for member in
                std::iter::once(host).chain(options.additional_domains.iter().map(String::as_str))
            {
                query = query.bind(member).bind(owner).bind(host);
            }
            query.execute(connection).await.map(|_| ())
        });
        match inserted {
            Ok(()) => Ok(true),
            Err(error)
                if error
                    .as_database_error()
                    .is_some_and(|db| db.is_unique_violation()) =>
            {
                Ok(false)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// 从已锁定域名定位其活动策略，附加域名手动换证也必须废止旧任务。
    pub(super) async fn acme_group_host(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        host: &str,
    ) -> Result<Option<String>> {
        let select =
            self.sql("SELECT policy_host FROM public_domain_acme_members WHERE host=? AND owner=?");
        Ok(native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*select))
                .bind(host)
                .bind(owner)
                .fetch_optional(connection)
                .await?
                .map(|row| row.try_get_unchecked("policy_host"))
                .transpose()?
        }))
    }

    /// 验证任务中的每份证书属于本次申请的同一证书链，私钥由上层按成员分别封装。
    pub(super) async fn publish_acme_group(
        &self,
        tx: &mut NativeTransaction,
        job: &super::DomainAcmeJob,
        members: &[(String, DomainCertificate, DomainCertificateMaterial)],
    ) -> Result<()> {
        let options = &job.policy.options;
        ensure!(
            members.len() == options.additional_domains.len() + 1,
            "签发结果缺少域名"
        );
        // 授权不仅要求域名仍归当前账号，还要求所发布的集合与活动策略完全一致。
        let active =
            self.sql("SELECT host FROM public_domain_acme_members WHERE policy_host=? AND owner=?");
        let mut assigned: HashSet<String> = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*active))
                .bind(&job.host)
                .bind(&job.owner)
                .fetch_all(connection)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked("host"))
                .collect::<sqlx::Result<_>>()?
        });
        ensure!(
            assigned.len() == members.len(),
            "当前域名续签授权数量已变化"
        );
        let expected = std::iter::once(job.host.as_str())
            .chain(options.additional_domains.iter().map(String::as_str));
        for (name, (host, certificate, material)) in expected.zip(members) {
            ensure!(
                name == host
                    && assigned.remove(host)
                    && certificate.resource_id == DomainCertificate::resource_id(host)
                    && certificate.fingerprint == members[0].1.fingerprint
                    && certificate.expires_at == members[0].1.expires_at
                    && material.certificate_pem == members[0].2.certificate_pem
                    && !material.sealed_key.is_empty(),
                "签发证书与申请域名集合不一致"
            );
        }
        for (host, certificate, material) in members {
            ensure!(
                self.replace_domain_certificate(tx, host, &job.owner, certificate, material)
                    .await?,
                "续签域名在写入证书前已变化"
            );
        }
        Ok(())
    }
}
