//! 重新建立授权前，清除恢复点中的旧凭据并暂停业务配置。

use super::sql;
use crate::Backend;
use crate::upgrade::connection::{MigrationSession, RuntimeConnection};
use anyhow::Result;

pub(super) async fn reset(
    tx: &mut MigrationSession<'_>,
    backend: Backend,
    password_hash: &str,
) -> Result<()> {
    let admin = sql(
        backend,
        "UPDATE accounts SET password=?,must_change=0 WHERE username='admin' AND role='admin'",
    );
    tx.execute(&admin, &[password_hash.into()]).await?;
    let exists: i64 = tx
        .fetch_one(
            "SELECT COUNT(*) FROM accounts WHERE username='admin' AND role='admin'",
            &[],
        )
        .await?
        .required_number(0)?;
    if exists == 0 {
        let insert = sql(
            backend,
            "INSERT INTO accounts(username,role,password,must_change) VALUES('admin','admin',?,0)",
        );
        tx.execute(&insert, &[password_hash.into()]).await?;
    }

    // 保留资源主键、归属和历史，旧证书、旧令牌与待执行授权均失效。
    let statements = [
        "DELETE FROM admin",
        "UPDATE account_access_state SET enabled=CASE WHEN owner='admin' THEN 1 ELSE 0 END,revision=revision+1 \
         WHERE owner IN (SELECT username FROM accounts WHERE role<>'project')",
        "INSERT INTO account_access_state(owner,enabled,revision) SELECT a.username,0,1 FROM accounts a \
         LEFT JOIN account_access_state s ON s.owner=a.username \
         WHERE a.role NOT IN ('admin','project') AND s.owner IS NULL",
        "UPDATE accounts SET password='-',must_change=1 WHERE role NOT IN ('admin','project')",
        "UPDATE projects SET revision=revision+1",
        "DELETE FROM project_members",
        "INSERT INTO project_members(project,username,role) SELECT id,'admin','owner' FROM projects",
        "UPDATE project_service_accounts SET revoked=1",
        "DELETE FROM ssh_gateway_ports",
        "DELETE FROM ssh_gateway_identities",
        "DELETE FROM client_keys",
        "DELETE FROM device_identities",
        "DELETE FROM certificates",
        "UPDATE clients SET rotate=0 WHERE rotate<>0",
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
        "UPDATE mappings SET enabled=0 WHERE enabled<>0",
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
