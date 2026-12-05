//! 核对恢复点登记的托管安全材料，不推进恢复阶段。

use super::active;
use crate::{database::managed_bootstrap::BootstrapBinding, maintenance::Endpoint};
use anyhow::{Context, Result, ensure};
use std::future::Future;
use uuid::Uuid;

/// 持恢复排他权核对登记代次与调用方提供的托管材料。
pub async fn verify_managed<F>(
    endpoint: Endpoint<'_>,
    recovery_id: Uuid,
    verify: impl FnOnce(BootstrapBinding) -> F,
) -> Result<()>
where
    F: Future<Output = Result<()>>,
{
    let (mut locked, _) = active(endpoint, recovery_id).await?;
    let record = locked.connection.session().fetch_optional(
        "SELECT installation_id,database_nonce,material_digest FROM managed_bootstrap WHERE id=1",
        &[],
    )
    .await?
    .context("恢复点没有托管部署登记")?;
    let installation_id = record.required_text(0)?;
    ensure!(installation_id != "external", "恢复点采用外部部署材料");
    let binding = BootstrapBinding {
        installation_id,
        database_nonce: record.required_text(1)?,
        material_digest: record.text(2)?,
    };
    verify(binding).await?;
    locked.connection.close().await?;
    Ok(())
}
