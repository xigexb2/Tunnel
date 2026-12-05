//! 核对恢复点登记的托管安全材料，不推进恢复阶段。

use super::active;
use crate::{MANAGED_MATERIAL_NAMESPACE, maintenance::Endpoint};
use anyhow::{Context, Result, ensure};
use uuid::Uuid;
use zeroize::Zeroizing;

/// 持恢复排他权核对登记代次与调用方提供的托管材料。
pub async fn verify_managed(
    endpoint: Endpoint<'_>,
    recovery_id: Uuid,
    verify: impl FnOnce(&[u8], &str) -> Result<()>,
) -> Result<()> {
    let (mut locked, _) = active(endpoint, recovery_id).await?;
    let record = locked
        .connection
        .session()
        .fetch_optional(
            "SELECT installation_id,material_digest FROM managed_bootstrap WHERE id=1",
            &[],
        )
        .await?
        .context("恢复点没有托管部署登记")?;
    let installation_id = record.required_text(0)?;
    ensure!(installation_id != "external", "恢复点采用外部部署材料");
    let digest = record.required_text(1)?;
    let material = Zeroizing::new(
        locked
            .connection
            .session()
            .runtime_bytes(MANAGED_MATERIAL_NAMESPACE, &digest)
            .await?,
    );
    verify(&material, &digest)?;
    locked.connection.close().await?;
    Ok(())
}
