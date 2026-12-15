//! 服务器直连使用独立的业务标识和空设备外键，真实客户端仍须校验归属。

use crate::{
    Database, Mapping, PublicRouteConfig, WebProxyError,
    repository::{NativeTransaction, native_transaction},
};
use anyhow::{Context, Result, ensure};
use tunnel_protocol::target::TargetProtocol;
use uuid::Uuid;

/// 管理接口中的直连标识，不参与客户端注册、领证或下发。
pub const SERVER_PROVIDER: &str = "server";

pub(crate) fn client_id(provider: &str) -> Option<&str> {
    (provider != SERVER_PROVIDER).then_some(provider)
}

pub(crate) fn normalize(provider: &mut String) -> Result<Option<Uuid>> {
    if provider == SERVER_PROVIDER {
        return Ok(None);
    }
    let id = Uuid::parse_str(provider).context("提供端 ID 无效")?;
    *provider = id.to_string();
    Ok(Some(id))
}

pub(crate) fn validate_native(mapping: &Mapping) -> Result<()> {
    if mapping.provider != SERVER_PROVIDER {
        return Ok(());
    }
    ensure!(mapping.port.is_some(), "服务器直连需要原生业务端口");
    ensure!(
        matches!(
            (mapping.kind.as_str(), mapping.target_protocol),
            ("tcp", None | Some(TargetProtocol::Tcp)) | ("udp", None | Some(TargetProtocol::Udp))
        ) && mapping.target_adapter.is_none(),
        "服务器直连仅支持同协议的 TCP 或 UDP 原生目标"
    );
    ensure!(
        mapping.relay_protocol.is_none() && mapping.relay_compression.is_none(),
        "服务器直连不使用中继协议或压缩"
    );
    Ok(())
}

pub(crate) fn validate_public(config: &PublicRouteConfig) -> Result<()> {
    let direct = config.provider == SERVER_PROVIDER;
    ensure!(
        config
            .members()
            .all(|(provider, _)| (provider == SERVER_PROVIDER) == direct),
        WebProxyError("同一业务路由不能混用服务器直连和客户端目标")
    );
    ensure!(
        !direct || (config.relay_protocol.is_none() && config.relay_compression.is_none()),
        WebProxyError("服务器直连不使用中继协议或压缩")
    );
    Ok(())
}

impl Database {
    /// 原生主目标切换时一并校验已有备选目标，避免在同一调度组混用两种连接模式。
    pub(super) async fn verify_route_provider(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        row: &Mapping,
    ) -> Result<()> {
        validate_native(row)?;
        if let Some(device) = client_id(&row.provider) {
            self.ensure_native_provider_in(tx, device).await?;
            let query = self.sql("SELECT 1 FROM client_owners WHERE client_id=? AND owner=?");
            let owned = native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*query))
                    .bind(device)
                    .bind(owner)
                    .fetch_optional(connection)
                    .await?
                    .is_some()
            });
            ensure!(owned, "提供端不存在或不属于当前账号");
        }
        let query = self.sql(
            "SELECT 1 FROM native_route_backends WHERE owner=? AND path=?
             AND CASE WHEN provider IS NULL THEN 1 ELSE 0 END<>? LIMIT 1",
        );
        let mixed = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*query))
                .bind(owner)
                .bind(&row.path)
                .bind(i64::from(row.provider == SERVER_PROVIDER))
                .fetch_optional(connection)
                .await?
                .is_some()
        });
        ensure!(!mixed, "请先移除其他连接模式的后端");
        Ok(())
    }
}
