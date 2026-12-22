//! v0.0.6 到当前版本的独立证书资源迁移。

use super::{
    Backend, MaintenanceConnection, MaintenanceSession, MigrationStep, server, source, sqlite,
};
use anyhow::{Context, Result};

pub(super) async fn run(
    connection: &mut MaintenanceConnection,
    backend: Backend,
    ready: i64,
    source_signature: &str,
    source: &'static str,
) -> Result<()> {
    let session = &mut connection.session();
    source::validate(session, backend, ready == 0, MigrationStep::V006ToCurrent)
        .await
        .with_context(|| format!("升级前校验 {source} 原库结构失败"))?;
    tracing::info!(
        resume = ready == 0,
        source,
        "开始单向升级数据库证书资源结构"
    );
    match backend {
        Backend::Sqlite => {
            sqlite::run(connection, source_signature, MigrationStep::V006ToCurrent).await?
        }
        Backend::Mysql | Backend::Postgres => {
            server::run(
                connection,
                backend,
                source_signature,
                MigrationStep::V006ToCurrent,
            )
            .await?
        }
    }
    Ok(())
}
/// 将旧的按域名证书材料转换为独立资源。旧数据无法证明多个域名属于同一张证书，
/// 因此每个旧域名生成一个资源并保留原指纹，避免迁移时错误合并证书。
pub(super) async fn migrate_certificate_resources(
    session: &mut MaintenanceSession<'_>,
) -> Result<()> {
    session
        .execute(
            "INSERT INTO public_certificates
                (id,owner,name,source,fingerprint,expires_at,uploaded_at,algorithm,status,revision)
             SELECT c.resource_id,c.owner,c.host,'manual',c.fingerprint,c.expires_at,c.uploaded_at,
                    NULL,'valid',1
             FROM public_domain_certificates c
             WHERE NOT EXISTS(SELECT 1 FROM public_certificates n WHERE n.id=c.resource_id)",
            &[],
        )
        .await
        .context("回填旧域名证书资源失败")?;
    session
        .execute(
            "INSERT INTO public_certificate_domains(certificate_id,host,owner,is_primary)
             SELECT c.resource_id,c.host,c.owner,1
             FROM public_domain_certificates c
             WHERE NOT EXISTS(
                 SELECT 1 FROM public_certificate_domains d
                 WHERE d.certificate_id=c.resource_id AND d.host=c.host AND d.owner=c.owner
             )",
            &[],
        )
        .await
        .context("回填旧域名证书绑定失败")?;
    session
        .execute(
            "INSERT INTO public_certificate_history
                (certificate_id,replacement_order,fingerprint,expires_at,uploaded_at)
             SELECT c.resource_id,h.replacement_order,h.fingerprint,h.expires_at,h.uploaded_at
             FROM public_domain_certificate_history h
             JOIN public_domain_certificates c ON c.host=h.host AND c.owner=h.owner
             WHERE NOT EXISTS(
                 SELECT 1 FROM public_certificate_history n
                 WHERE n.certificate_id=c.resource_id AND n.replacement_order=h.replacement_order
             )",
            &[],
        )
        .await
        .context("回填旧域名证书历史失败")?;
    Ok(())
}
