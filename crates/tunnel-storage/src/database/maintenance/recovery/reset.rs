//! 重新建立授权前，清除恢复点中的旧凭据并暂停业务配置。

use super::sql;
use crate::accounts::{ACCOUNT_LAYOUT, accounts_need_admin};
use crate::database::connection::{Bind, MaintenanceSession, RuntimeConnection};
use crate::{Backend, DEVICE_KEY_SECRET, DeviceKeyCipher};
use anyhow::{Result, ensure};
use zeroize::Zeroizing;

/// 仅重写已配置的兼容入口，损坏的密文或部署密钥会中止整个恢复事务
pub(super) async fn compat_clients(
    tx: &mut MaintenanceSession<'_>,
    backend: Backend,
    reset: impl FnOnce(&DeviceKeyCipher, &[u8]) -> Result<Vec<u8>>,
) -> Result<()> {
    let (namespace, key) = DeviceKeyCipher::COMPAT_CLIENT_SETTINGS;
    let sealed = match tx.runtime_bytes(namespace, key).await {
        Ok(value) => value,
        Err(sqlx::Error::RowNotFound) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let secret = Zeroizing::new(
        tx.runtime_bytes(DEVICE_KEY_SECRET.0, DEVICE_KEY_SECRET.1)
            .await?,
    );
    let replacement = reset(&DeviceKeyCipher::new(&secret)?, &sealed)?;
    let changed = tx
        .execute(
            &sql(
                backend,
                "UPDATE runtime_state SET state_value=? WHERE namespace=? AND state_key=?",
            ),
            &[
                Bind::Binary(&replacement),
                Bind::Binary(namespace.as_bytes()),
                Bind::Binary(key.as_bytes()),
            ],
        )
        .await?;
    ensure!(changed == 1, "兼容客户端恢复记录已变更");
    Ok(())
}

/// 在调用方持有的维护事务中重置认证材料与相关恢复状态
pub(super) async fn reset(
    tx: &mut MaintenanceSession<'_>,
    backend: Backend,
    password_hash: &str,
) -> Result<()> {
    let layout = tx.fetch_one(ACCOUNT_LAYOUT, &[]).await?;
    ensure!(
        !accounts_need_admin(
            layout.required_number(0)?,
            layout.required_number(1)?,
            layout.required_number(2)?
        )?,
        "受控恢复需要已存在的内置管理员 admin"
    );
    let admin = sql(
        backend,
        "UPDATE accounts SET password=?,must_change=0 WHERE username='admin' AND role='admin'",
    );
    tx.execute(&admin, &[password_hash.into()]).await?;

    // 保留资源主键、归属和历史，旧证书、旧令牌与待执行授权均失效。
    let statements = [
        "UPDATE account_access_state SET enabled=CASE WHEN owner='admin' THEN 1 ELSE 0 END,revision=revision+1",
        "INSERT INTO account_access_state(owner,enabled,revision) SELECT a.username,0,1 FROM accounts a \
         LEFT JOIN account_access_state s ON s.owner=a.username \
         WHERE a.role='user' AND s.owner IS NULL",
        "UPDATE accounts SET password='-',must_change=1 WHERE role='user'",
        "DELETE FROM account_totp",
        "DELETE FROM ssh_gateway_ports",
        "DELETE FROM ssh_gateway_identities",
        "DELETE FROM client_certificate_bundles",
        "DELETE FROM client_keys",
        "DELETE FROM device_identities",
        "DELETE FROM certificates",
        "UPDATE device_rotation_operations SET status='cancelled',error='受控恢复已废止原凭据' \
         WHERE status IN ('waiting_client','verifying','draining','needs_attention')",
        "UPDATE visitor_access SET enabled=0 WHERE enabled<>0",
        "DELETE FROM flow_direct_report_grants",
        "DELETE FROM flow_direct_provider_replay",
        "UPDATE private_access_grants SET revoked=1 WHERE revoked=0",
        "UPDATE private_route_access SET digest=''",
        "UPDATE mapping_config_changes SET phase='failed',detail='secure_recovery' WHERE phase IN ('pending','committed')",
        "DELETE FROM mapping_device_assignments",
        "DELETE FROM native_port_claims",
        "UPDATE native_routes SET enabled=0 WHERE enabled<>0",
        "UPDATE account_routes SET enabled=0 WHERE enabled<>0",
        "UPDATE public_routes SET enabled=0,revision=revision+1,password_hash=CASE WHEN password_hash='' THEN '' ELSE '-' END",
        "UPDATE gateway_rotation_operations SET status='cancelled',error='受控恢复已废止待执行轮换' \
         WHERE status IN ('queued','preparing','verifying','activating')",
        "UPDATE material_rotations SET status='cancelled',revision=revision+1,result_code='secure_recovery' \
         WHERE status IN ('queued','preparing','waiting_external','waiting_restart','verifying','activating','retry_wait')",
        "UPDATE notification_channels SET enabled=0,revision=revision+1 WHERE enabled<>0",
        "DELETE FROM notification_job_events",
    ];
    for statement in statements {
        tx.statement(statement).await?;
    }
    let cancel_deliveries = sql(
        backend,
        "UPDATE notification_deliveries SET status='cancelled',finished_at=?,attempt_id=NULL,lease_until=NULL,result_code='secure_recovery' \
         WHERE status IN ('queued','retry_wait','sending')",
    );
    tx.execute(&cancel_deliveries, &[tunnel_pki::now().into()])
        .await?;
    Ok(())
}
