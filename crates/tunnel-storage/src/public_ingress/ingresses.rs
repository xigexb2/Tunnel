//! WebSocket 入口持有域名和监听端口，关联表限定子路径的归属。

use super::{
    PublicKind, PublicRoute, PublicRouteChange, PublicRouteConfig, PublicRouteConflict,
    normalize_public_host,
};
use crate::{
    Database,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use uuid::Uuid;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS route_ingresses (
    id VARCHAR(36) PRIMARY KEY, owner VARCHAR(40) NOT NULL, host VARCHAR(253) NOT NULL,
    label VARCHAR(120) NOT NULL, kind VARCHAR(8) NOT NULL, port BIGINT NOT NULL,
    revision BIGINT NOT NULL, UNIQUE(host,kind,port),
    FOREIGN KEY(host,owner) REFERENCES public_domains(host,owner)
);
CREATE TABLE IF NOT EXISTS route_ingress_paths (
    route_id VARCHAR(36) PRIMARY KEY, ingress_id VARCHAR(36) NOT NULL,
    FOREIGN KEY(route_id) REFERENCES public_routes(id) ON DELETE CASCADE,
    FOREIGN KEY(ingress_id) REFERENCES route_ingresses(id)
);
"#;

/// 已登记的协议入口、端口及配置修订
#[derive(Clone, Serialize)]
pub struct RouteIngress {
    pub id: String,
    pub label: String,
    pub host: String,
    pub kind: PublicKind,
    pub port: u16,
    pub revision: i64,
}

macro_rules! ingress_row {
    ($row:ty, $text:ident) => {
        impl FromRow<'_, $row> for RouteIngress {
            fn from_row(row: &$row) -> sqlx::Result<Self> {
                let port: i64 = row.try_get("port")?;
                let kind: String = row.$text("kind")?;
                Ok(Self {
                    id: row.$text("id")?,
                    label: row.$text("label")?,
                    host: row.$text("host")?,
                    kind: match kind.as_str() {
                        "ws" => PublicKind::Ws,
                        "wss" => PublicKind::Wss,
                        _ => return Err(sqlx::Error::Protocol("入口协议无效".into())),
                    },
                    port: u16::try_from(port)
                        .map_err(|error| sqlx::Error::Decode(Box::new(error)))?,
                    revision: row.try_get("revision")?,
                })
            }
        }
    };
}

ingress_row!(SqliteRow, try_get);
ingress_row!(PgRow, try_get);
ingress_row!(MySqlRow, try_get_unchecked);

impl RouteIngress {
    /// 校验并规范域名、入口协议和端口组合
    pub fn normalized(label: String, host: &str, kind: PublicKind, port: u16) -> Result<Self> {
        let label = label.trim();
        ensure!(
            !label.is_empty() && label.chars().count() <= 120,
            "入口名称须为 1–120 字符"
        );
        ensure!(
            matches!(kind, PublicKind::Ws | PublicKind::Wss) && port != 0,
            "请选择 WS 或 WSS 及有效端口"
        );
        Ok(Self {
            id: Uuid::new_v4().to_string(),
            label: label.into(),
            host: normalize_public_host(host)?,
            kind,
            port,
            revision: 1,
        })
    }
}

fn ingress_error(error: sqlx::Error) -> anyhow::Error {
    if error
        .as_database_error()
        .is_some_and(|db| db.is_unique_violation())
    {
        return PublicRouteConflict("该端口和域名已存在相同协议的 WebSocket 入口").into();
    }
    error.into()
}

const PATHS: &str = "SELECT r.id,r.owner,r.revision,r.settings,r.password_hash FROM public_routes r
                     JOIN route_ingress_paths p ON p.route_id=r.id
                     WHERE r.owner=? AND p.ingress_id=? ORDER BY r.id";

impl Database {
    /// 获取入口下所有路径，用于端口切换前的校验及监听预留。
    pub async fn route_ingress_paths(&self, owner: &str, id: Uuid) -> Result<Vec<PublicRoute>> {
        let statement = self.sql(PATHS);
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(id.to_string())
                .fetch_all(pool)
                .await?
        }))
    }

    /// 读取当前账号名下的入口定义
    pub async fn route_ingresses(&self, owner: &str) -> Result<Vec<RouteIngress>> {
        let statement = self.sql("SELECT id,label,host,kind,port,revision FROM route_ingresses WHERE owner=? ORDER BY label,id LIMIT 500");
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .fetch_all(pool)
                .await?
        }))
    }

    /// 按账号和编号读取入口配置，未找到时返回空值
    pub async fn route_ingress(&self, owner: &str, id: Uuid) -> Result<Option<RouteIngress>> {
        let statement = self.sql(
            "SELECT id,label,host,kind,port,revision FROM route_ingresses WHERE owner=? AND id=?",
        );
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(id.to_string())
                .fetch_optional(pool)
                .await?
        }))
    }

    /// 新增指定域名、入口协议和端口组成的公网入口
    pub async fn create_route_ingress(&self, owner: &str, row: &RouteIngress) -> Result<()> {
        let mut tx = self.begin_native_security_write(owner).await?;
        if row.kind == PublicKind::Wss {
            self.require_route_certificate(&mut tx, owner, &row.host)
                .await?;
        }
        let count = self.native_count_sql("FROM route_ingresses WHERE owner=?");
        let statement = self.sql("INSERT INTO route_ingresses (id,owner,host,label,kind,port,revision) VALUES (?,?,?,?,?,?,1)");
        native_transaction!(&mut tx, connection, {
            let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(&*count))
                .bind(owner)
                .fetch_one(&mut *connection)
                .await?;
            ensure!(count < 500, "账号最多创建 500 个路由穿透入口");
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(&row.id)
                .bind(owner)
                .bind(&row.host)
                .bind(&row.label)
                .bind(row.kind.name())
                .bind(i64::from(row.port))
                .execute(connection)
                .await
                .map_err(ingress_error)?;
        });
        tx.commit().await?;
        Ok(())
    }

    /// 修改入口及全部子路径的端口、匹配键与配置代次，任一路径失败均回滚。
    pub async fn update_route_ingress(
        &self,
        owner: &str,
        old: &RouteIngress,
        row: &RouteIngress,
    ) -> Result<Option<Vec<PublicRouteChange>>> {
        let mut tx = self.begin_native_security_write(owner).await?;
        if row.kind == PublicKind::Wss {
            self.require_route_certificate(&mut tx, owner, &row.host)
                .await?;
        }
        let statement = self.sql(
            "UPDATE route_ingresses SET label=?,host=?,kind=?,port=?,revision=? WHERE owner=? AND id=? AND revision=?
            AND (?=1 OR NOT EXISTS (SELECT 1 FROM route_ingress_paths WHERE ingress_id=?))");
        let same_identity = old.host == row.host && old.kind == row.kind;
        let changed = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(&row.label)
                .bind(&row.host)
                .bind(row.kind.name())
                .bind(i64::from(row.port))
                .bind(row.revision)
                .bind(owner)
                .bind(&old.id)
                .bind(old.revision)
                .bind(i64::from(same_identity))
                .bind(&old.id)
                .execute(connection)
                .await
                .map_err(ingress_error)?
                .rows_affected()
                == 1
        });
        if !changed {
            return Ok(None);
        }
        let mut changes = Vec::new();
        if old.port != row.port {
            let statement = self.sql(PATHS);
            let routes: Vec<PublicRoute> = native_transaction!(&mut tx, connection, {
                sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                    .bind(owner)
                    .bind(&old.id)
                    .fetch_all(connection)
                    .await?
            });
            for route in routes {
                ensure!(
                    route.config.kind == row.kind
                        && route.config.host == row.host
                        && route.config.port == Some(old.port),
                    "入口路径与原监听配置不一致"
                );
                let mut config = route.config.clone();
                config.port = Some(row.port);
                let Some(change) = self
                    .update_public_route_in(
                        &mut tx,
                        &route,
                        config,
                        route.password_hash.clone(),
                        (row.kind == PublicKind::Wss).then_some(row.host.as_str()),
                    )
                    .await?
                else {
                    return Ok(None);
                };
                changes.push(change);
            }
        }
        tx.commit().await?;
        Ok(Some(changes))
    }

    /// 按账号删除入口，处理已关联路径的限制
    pub async fn delete_route_ingress(&self, owner: &str, id: Uuid, revision: i64) -> Result<bool> {
        let mut tx = self.begin_native_security_write(owner).await?;
        let statement = self.sql(
            "DELETE FROM route_ingresses WHERE owner=? AND id=? AND revision=?
            AND NOT EXISTS (SELECT 1 FROM route_ingress_paths WHERE ingress_id=?)",
        );
        let id = id.to_string();
        let deleted = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(&id)
                .bind(revision)
                .bind(&id)
                .execute(connection)
                .await?
                .rows_affected()
                == 1
        });
        tx.commit().await?;
        Ok(deleted)
    }

    /// 在指定入口下增加业务路径
    pub(super) async fn add_route_ingress_path(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        id: &str,
        config: &PublicRouteConfig,
    ) -> Result<()> {
        let Some(ingress) = config.ingress_id else {
            return Ok(());
        };
        let port = config
            .port
            .ok_or_else(|| anyhow::anyhow!("缺少路由入口端口"))?;
        let statement = self.sql(
            "INSERT INTO route_ingress_paths (route_id,ingress_id)
             SELECT ?,id FROM route_ingresses WHERE id=? AND owner=? AND host=? AND kind=? AND port=?");
        let added = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(id)
                .bind(ingress.to_string())
                .bind(owner)
                .bind(&config.host)
                .bind(config.kind.name())
                .bind(i64::from(port))
                .execute(connection)
                .await?
                .rows_affected()
        });
        ensure!(added == 1, "路由入口已变更，请刷新后重试");
        Ok(())
    }
}
