//! 在授权与映射写入时检查同一客户端的监听端口是否冲突

use super::Database;
use crate::{
    Mapping,
    repository::{NativeTransaction, native_transaction},
};
use anyhow::{Result, ensure};
use sqlx::Row;
use tunnel_protocol::PrivateKind;

const CONFLICT: &str = "该客户端的同协议监听地址已被其他映射使用";

impl Database {
    pub(super) async fn ensure_visitor_listener(
        &self,
        tx: &mut NativeTransaction,
        (owner, path, device): (&str, &str, &str),
        listen: &str,
        kinds: (&str, Option<&str>),
    ) -> Result<()> {
        let bindings = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "SELECT r.kind,m.desired FROM visitor_access a
                 JOIN account_routes r ON r.owner=a.owner AND r.path=a.path
                 LEFT JOIN mapping_config_changes m ON m.owner=r.owner AND m.path=r.path
                   AND m.phase IN ('pending','committed')
                 WHERE a.owner=? AND a.visitor=? AND a.listen_addr=? AND a.path<>? AND a.enabled=1",
            )))
            .bind(owner)
            .bind(device)
            .bind(listen)
            .bind(path)
            .try_map(|row| {
                Ok((
                    Row::try_get_unchecked(&row, 0)?,
                    Row::try_get_unchecked(&row, 1)?,
                ))
            })
            .fetch_all(connection)
            .await?
        });
        ensure_distinct(bindings, kinds)
    }

    /// 映射写入与访问授权写入均在映射写锁保护下执行
    pub(crate) async fn ensure_visitor_transport_change(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        mapping: &Mapping,
    ) -> Result<()> {
        let bindings = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "SELECT r.kind,m.desired
                 FROM account_routes current_route
                 JOIN visitor_access a ON a.owner=current_route.owner AND a.path=current_route.path
                 JOIN visitor_access b ON b.owner=a.owner AND b.visitor=a.visitor
                   AND b.listen_addr=a.listen_addr AND b.path<>a.path AND b.enabled=1
                 JOIN account_routes r ON r.owner=b.owner AND r.path=b.path
                 LEFT JOIN mapping_config_changes m ON m.owner=r.owner AND m.path=r.path
                   AND m.phase IN ('pending','committed')
                 WHERE current_route.owner=? AND current_route.path=? AND current_route.kind<>?
                   AND a.enabled=1 AND a.listen_addr<>''",
            )))
            .bind(owner)
            .bind(&mapping.path)
            .bind(&mapping.kind)
            .try_map(|row| {
                Ok((
                    Row::try_get_unchecked(&row, 0)?,
                    Row::try_get_unchecked(&row, 1)?,
                ))
            })
            .fetch_all(connection)
            .await?
        });
        ensure_distinct(bindings, (&mapping.kind, None))
    }
}

fn ensure_distinct(
    bindings: Vec<(String, Option<String>)>,
    (current, pending): (&str, Option<&str>),
) -> Result<()> {
    let current = transport(current);
    let pending = pending.map(transport);
    let conflicts = |kind: &str| {
        let other = transport(kind);
        current == other || pending == Some(other)
    };
    for (kind, desired) in bindings {
        ensure!(!conflicts(&kind), CONFLICT);
        if let Some(desired) = desired {
            // 控制面确认前为待应用协议保留监听，防止提交时出现新冲突
            let desired: Mapping = serde_json::from_str(&desired)?;
            ensure!(!conflicts(&desired.kind), CONFLICT);
        }
    }
    Ok(())
}

fn transport(kind: &str) -> &str {
    PrivateKind::from_name(kind).map_or(kind, |kind| kind.transport().name())
}
