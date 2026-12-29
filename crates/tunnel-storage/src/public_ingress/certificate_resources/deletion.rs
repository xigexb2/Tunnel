//! 公网SSL证书和域名删除占用检查。

use super::{CertificateDeleteBlocker, DomainDeleteBlocker};
use crate::{Database, repository::native_read};
use anyhow::Result;

impl Database {
    pub async fn public_certificate_delete_blockers(
        &self,
        id: &str,
        owner: &str,
    ) -> Result<Vec<CertificateDeleteBlocker>> {
        let bindings = self
            .sql("SELECT host FROM public_certificate_domains WHERE certificate_id=? AND owner=?");
        let history = self
            .sql("SELECT replacement_order FROM public_certificate_history h JOIN public_certificates c ON c.id=h.certificate_id WHERE h.certificate_id=? AND c.owner=?");
        let binding_rows: Vec<String> = native_read!(self, pool, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(&*bindings))
                .bind(id)
                .bind(owner)
                .fetch_all(pool)
                .await?
        });
        let history_rows: Vec<i64> = native_read!(self, pool, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(&*history))
                .bind(id)
                .bind(owner)
                .fetch_all(pool)
                .await?
        });
        let mut blockers = Vec::with_capacity(binding_rows.len() + history_rows.len());
        for host in binding_rows {
            blockers.push(CertificateDeleteBlocker {
                certificate_id: id.to_owned(),
                kind: "domain_binding".into(),
                resource: host.clone(),
            });
            for blocker in self.public_domain_delete_blockers(&host, owner).await? {
                blockers.push(CertificateDeleteBlocker {
                    certificate_id: id.to_owned(),
                    kind: format!("domain_{}", blocker.kind),
                    resource: blocker.resource,
                });
            }
        }
        blockers.extend(
            history_rows
                .into_iter()
                .map(|resource| CertificateDeleteBlocker {
                    certificate_id: id.to_owned(),
                    kind: "history".into(),
                    resource: resource.to_string(),
                }),
        );
        Ok(blockers)
    }

    /// 汇总域名删除的证书、路由、入口和 ACME 引用。
    pub async fn public_domain_delete_blockers(
        &self,
        host: &str,
        owner: &str,
    ) -> Result<Vec<DomainDeleteBlocker>> {
        let mut blockers = Vec::new();
        let checks = [
            (
                "certificate_binding",
                "SELECT 1 FROM public_certificate_domains WHERE host=? AND owner=?",
            ),
            (
                "certificate",
                "SELECT 1 FROM public_domain_certificates WHERE host=? AND owner=?",
            ),
            (
                "certificate_history",
                "SELECT 1 FROM public_domain_certificate_history WHERE host=? AND owner=?",
            ),
            (
                "acme_policy",
                "SELECT 1 FROM public_domain_acme_policies WHERE host=? AND owner=?",
            ),
            (
                "acme_member",
                "SELECT 1 FROM public_domain_acme_members WHERE host=? AND owner=?",
            ),
            (
                "route",
                "SELECT 1 FROM public_routes WHERE host=? AND owner=?",
            ),
            (
                "route_ingress",
                "SELECT 1 FROM route_ingresses WHERE host=? AND owner=?",
            ),
        ];
        for (kind, statement) in checks {
            let sql = self.sql(statement);
            if native_read!(self, pool, {
                sqlx::query(sqlx::AssertSqlSafe(&*sql))
                    .bind(host)
                    .bind(owner)
                    .fetch_optional(pool)
                    .await?
                    .is_some()
            }) {
                blockers.push(DomainDeleteBlocker {
                    host: host.to_owned(),
                    kind: kind.into(),
                    resource: host.to_owned(),
                });
            }
        }
        Ok(blockers)
    }
}
