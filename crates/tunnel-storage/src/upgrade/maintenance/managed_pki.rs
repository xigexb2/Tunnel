//! 停机切换托管 PKI 材料，原数据库绑定与其他材料继续有效。

use super::{open, recovery};
use crate::{Backend, managed_bootstrap::BootstrapBinding, transfer::Endpoint};
use anyhow::{Context, Result, ensure};
use std::future::Future;

pub struct ManagedPkiMigration {
    pub previous_digest: String,
    pub active_digest: String,
}

/// 发布候选成功后，以现有卷绑定和材料指纹为条件提交唯一的活动代次。
pub async fn replace_managed_pki<F>(
    endpoint: Endpoint<'_>,
    publish: impl FnOnce(BootstrapBinding) -> F,
) -> Result<ManagedPkiMigration>
where
    F: Future<Output = Result<String>>,
{
    let backend = endpoint.backend;
    let (report, mut locked) = open(endpoint, true).await?;
    ensure!(
        report.target_schema == report.applied_schema && report.pending_schema.is_none(),
        "托管 PKI 迁移要求数据库结构已升级完成"
    );
    recovery::ensure_inactive(&mut locked.connection).await?;
    let mut session = locked.connection.session();
    let record = session
        .fetch_optional(
            "SELECT installation_id,database_nonce,material_digest FROM managed_bootstrap WHERE id=1",
            &[],
        )
        .await?
        .context("数据库没有托管材料登记")?;
    let installation_id = record.required_text(0)?;
    ensure!(installation_id != "external", "数据库使用外部 PKI 材料");
    let database_nonce = record.required_text(1)?;
    let previous_digest = record.text(2)?.context("数据库没有已发布的托管材料代次")?;
    let active_digest = publish(BootstrapBinding {
        installation_id: installation_id.clone(),
        database_nonce: database_nonce.clone(),
        material_digest: Some(previous_digest.clone()),
    })
    .await?;
    if active_digest != previous_digest {
        let pending = session
            .fetch_optional(
                "SELECT id FROM material_rotations WHERE status IN \
                 ('queued','preparing','verifying','waiting_external') LIMIT 1",
                &[],
            )
            .await?;
        ensure!(pending.is_none(), "请先完成或取消待处理的安全材料轮换");
        let statement = match backend {
            Backend::Postgres => {
                "UPDATE managed_bootstrap SET material_digest=$1 WHERE id=1 AND installation_id=$2 \
                 AND database_nonce=$3 AND material_digest=$4"
            }
            Backend::Sqlite | Backend::Mysql => {
                "UPDATE managed_bootstrap SET material_digest=? WHERE id=1 AND installation_id=? \
                 AND database_nonce=? AND material_digest=?"
            }
        };
        let changed = session
            .execute(
                statement,
                &[
                    active_digest.as_str().into(),
                    installation_id.as_str().into(),
                    database_nonce.as_str().into(),
                    previous_digest.as_str().into(),
                ],
            )
            .await?;
        ensure!(changed == 1, "数据库绑定或活动材料已变化，请重新核对数据卷");
    }
    Ok(ManagedPkiMigration {
        previous_digest,
        active_digest,
    })
}
