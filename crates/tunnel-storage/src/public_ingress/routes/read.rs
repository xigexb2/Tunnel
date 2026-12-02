//! 网关转发、健康检查和管理台通过原生连接查询公网路由。

use super::socket_route_key;
use crate::{Database, PublicKind, PublicRoute, repository::native_read};
use anyhow::Result;
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};

macro_rules! route_row {
    ($driver_row:ty, $text:ident) => {
        impl FromRow<'_, $driver_row> for PublicRoute {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                let settings: String = row.$text("settings")?;
                let config = serde_json::from_str(&settings).map_err(|source| {
                    sqlx::Error::ColumnDecode {
                        index: "settings".into(),
                        source: Box::new(source),
                    }
                })?;
                let password: String = row.$text("password_hash")?;
                Ok(Self {
                    id: row.$text("id")?,
                    owner: row.$text("owner")?,
                    revision: row.try_get("revision")?,
                    config,
                    requires_password: !password.is_empty(),
                    password_hash: (!password.is_empty()).then_some(password),
                })
            }
        }
    };
}

route_row!(SqliteRow, try_get);
route_row!(PgRow, try_get);
// MySQL 为二进制排序规则的字符列设置标记，仍需执行 UTF-8 校验。
route_row!(MySqlRow, try_get_unchecked);

impl Database {
    pub async fn public_routes(&self, owner: &str) -> Result<Vec<PublicRoute>> {
        let statement = self.sql(
            "SELECT id,owner,revision,settings,password_hash FROM public_routes \
             WHERE owner=? ORDER BY host,id LIMIT 500",
        );
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .fetch_all(pool)
                .await?
        }))
    }

    pub async fn public_route(&self, owner: &str, id: &str) -> Result<Option<PublicRoute>> {
        let statement = self.sql(
            "SELECT id,owner,revision,settings,password_hash FROM public_routes WHERE owner=? AND id=?",
        );
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(id)
                .fetch_optional(pool)
                .await?
        }))
    }

    /// 查询当前需要公网专用监听的业务类型。
    pub async fn enabled_public_kinds(&self) -> Result<Vec<PublicKind>> {
        let statement = "SELECT DISTINCT kind FROM public_routes WHERE enabled=1 ORDER BY kind";
        let kinds: Vec<String> = native_read!(self, pool, {
            sqlx::query(statement)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked("kind"))
                .collect::<sqlx::Result<_>>()?
        });
        kinds
            .iter()
            .map(|kind| match kind.as_str() {
                "http" => Ok(PublicKind::Http),
                "https" => Ok(PublicKind::Https),
                "tcpmux" => Ok(PublicKind::Tcpmux),
                "ws" => Ok(PublicKind::Ws),
                "wss" => Ok(PublicKind::Wss),
                _ => anyhow::bail!("未知的公网业务类型 {kind}"),
            })
            .collect()
    }

    /// 按主键分页扫描启用的路由，避免调度器一次读取全部账号的配置。
    pub async fn public_routes_for_health(&self, after_id: &str) -> Result<Vec<PublicRoute>> {
        let statement = self.sql(
            "SELECT id,owner,revision,settings,password_hash FROM public_routes \
             WHERE id>? AND enabled=1 ORDER BY id LIMIT 128",
        );
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(after_id)
                .fetch_all(pool)
                .await?
        }))
    }

    /// 域名授权是外键，查询主机时最多取一个账号的 128 条已启用路由。
    pub async fn public_routes_for_host(
        &self,
        host: &str,
        kind: PublicKind,
    ) -> Result<Vec<PublicRoute>> {
        let statement = self.sql(
            "SELECT id,owner,revision,settings,password_hash FROM public_routes \
             WHERE host=? AND kind=? AND enabled=1 LIMIT 128",
        );
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(host)
                .bind(kind.name())
                .fetch_all(pool)
                .await?
        }))
    }

    pub async fn public_socket_route(
        &self,
        host: &str,
        kind: PublicKind,
        port: u16,
        path: &str,
    ) -> Result<Option<PublicRoute>> {
        let key = socket_route_key(port, path)?;
        let statement = self.sql(
            "SELECT r.id,r.owner,r.revision,r.settings,r.password_hash FROM public_domains d \
             JOIN public_routes r ON r.host=d.host AND r.owner=d.owner \
             WHERE d.host=? AND r.kind=? AND r.route_key=? AND r.enabled=1",
        );
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(host)
                .bind(kind.name())
                .bind(key)
                .fetch_optional(pool)
                .await?
        }))
    }

    pub async fn public_domain_owner(&self, host: &str) -> Result<Option<String>> {
        let statement = self.sql("SELECT owner FROM public_domains WHERE host=?");
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(host)
                .fetch_optional(pool)
                .await?
                .map(|row| row.try_get_unchecked("owner"))
                .transpose()?
        }))
    }
}
