//! 在同一查询快照中读取证书有效期、签发进度、材料可用性及域名关联。

use super::{
    CertificateResource,
    material::MATERIAL,
    queue::{CONFIG, Schedule},
};
use crate::{Backend, Database, repository::native_read};
use anyhow::Result;
use futures_util::TryStreamExt;
use sqlx::Row;

// 与域名管理的证书到期提示保持一致。
const EXPIRING_WINDOW: i64 = 14 * 86_400;

/// 保存签发配置不等于已经取得证书。续签失败也不应丢失现有材料的下载入口。
fn status(schedule: Option<&Schedule>, expires_at: Option<i64>, now: i64) -> &'static str {
    match schedule.map(|value| value.status(now)) {
        Some("running") => "running",
        Some("scheduled") => "queued",
        Some("failed" | "exhausted") => "failed",
        _ => match expires_at {
            Some(at) if at <= now => "expired",
            Some(at) if at <= now.saturating_add(EXPIRING_WINDOW) => "expiring",
            Some(_) => "valid",
            None if schedule.is_some_and(|value| !value.domains.is_empty()) => "configured",
            None => "missing",
        },
    }
}

impl Database {
    /// 只查询独立材料的索引键和域名材料的指纹，不读取证书链、私钥或 DNS 凭据。
    pub async fn public_certificate_resources(
        &self,
        owner: Option<&str>,
    ) -> Result<Vec<CertificateResource>> {
        let key = match self.backend {
            Backend::Sqlite => "CAST(c.id AS BLOB)",
            Backend::Mysql => "CAST(c.id AS BINARY)",
            Backend::Postgres => "convert_to(c.id,'UTF8')",
        };
        let scope = if owner.is_some() {
            "WHERE c.owner=?"
        } else {
            ""
        };
        let query = format!(
            "SELECT c.id,c.owner,c.name,c.source,c.enabled,c.fingerprint,c.expires_at,
                    c.uploaded_at,c.algorithm,c.revision,c.issuance_enabled,d.host,s.state_value,
                    m.state_key AS material_key,p.fingerprint AS domain_fingerprint
             FROM public_certificates c
             LEFT JOIN runtime_state s ON c.source='acme' AND s.namespace=? AND s.state_key={key}
             LEFT JOIN runtime_state m ON m.namespace=? AND m.state_key={key}
             LEFT JOIN public_certificate_domains d ON d.certificate_id=c.id AND d.owner=c.owner
             LEFT JOIN public_domain_certificates p ON p.host=d.host AND p.owner=d.owner
             {scope} ORDER BY c.name,c.id,d.is_primary DESC,d.host"
        );
        let sql = self.adapt_sql(&query);
        let now = tunnel_pki::now();
        let mut resources: Vec<CertificateResource> = Vec::new();
        native_read!(self, pool, {
            let mut query = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(CONFIG.as_bytes())
                .bind(MATERIAL.as_bytes());
            if let Some(owner) = owner {
                query = query.bind(owner);
            }
            // 同一资源的所有域名相邻，流式合并，避免逐张证书回查和重复解码调度记录。
            let mut rows = query.fetch(pool);
            while let Some(row) = rows.try_next().await? {
                let id: &str = row.try_get_unchecked("id")?;
                if resources.last().is_none_or(|item| item.id != id) {
                    let bytes: Option<&[u8]> = row.try_get_unchecked("state_value")?;
                    let schedule = bytes.map(serde_json::from_slice::<Schedule>).transpose()?;
                    let expires_at: Option<i64> = row.try_get("expires_at")?;
                    let enabled = row.try_get::<i64, _>("issuance_enabled")? != 0;
                    let renewal_at = schedule
                        .as_ref()
                        .filter(|_| enabled && expires_at.is_some())
                        .and_then(|value| value.renewal_at(now));
                    let fingerprint: Option<String> = row.try_get_unchecked("fingerprint")?;
                    let material: Option<&[u8]> = row.try_get_unchecked("material_key")?;
                    resources.push(CertificateResource {
                        id: id.to_owned(),
                        owner: row.try_get_unchecked("owner")?,
                        name: row.try_get_unchecked("name")?,
                        source: row.try_get_unchecked("source")?,
                        enabled: row.try_get::<i64, _>("enabled")? != 0,
                        downloadable: fingerprint.is_some() && material.is_some(),
                        fingerprint,
                        expires_at,
                        renewal_at,
                        uploaded_at: row.try_get("uploaded_at")?,
                        algorithm: row.try_get_unchecked("algorithm")?,
                        status: status(schedule.as_ref(), expires_at, now).to_owned(),
                        domain_count: 0,
                        domain_hosts: Vec::new(),
                        revision: row.try_get("revision")?,
                    });
                }
                if let Some(host) = row.try_get_unchecked::<Option<String>, _>("host")?
                    && let Some(resource) = resources.last_mut()
                {
                    let bound: Option<&str> = row.try_get_unchecked("domain_fingerprint")?;
                    resource.downloadable |=
                        bound.is_some() && bound == resource.fingerprint.as_deref();
                    resource.domain_hosts.push(host);
                    resource.domain_count += 1;
                }
            }
        });
        Ok(resources)
    }
}
