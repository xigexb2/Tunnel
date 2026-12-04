//! 网关转发、健康检查和管理台通过原生连接查询公网路由。

use super::socket_route_key;
use crate::{Database, PublicKind, PublicListenerPort, PublicRoute, repository::native_read};
use anyhow::Result;
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};

macro_rules! route_row {
    ($driver_row:ty, $text:ident) => {
        impl FromRow<'_, $driver_row> for PublicRoute {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                let settings: String = row.$text("settings")?;
                let config = crate::decode_persisted_route(&settings).map_err(|source| {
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
        let statement = "SELECT DISTINCT r.kind FROM public_routes r WHERE r.enabled=1
             AND NOT EXISTS(SELECT 1 FROM public_web_ports p WHERE p.route_id=r.id)
             ORDER BY r.kind";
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

    /// 分页查询共用 HTTP/HTTPS 与 HTTP/3 接入的已启用业务域名
    pub async fn enabled_web_hosts_after(&self, after: &str) -> Result<Vec<String>> {
        let statement = self.sql(
            "SELECT DISTINCT host FROM public_routes
             WHERE kind='http' AND enabled=1 AND host>? ORDER BY host LIMIT 256",
        );
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(after)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked("host"))
                .collect::<sqlx::Result<_>>()?
        }))
    }

    /// 查询共享端口的 TCP 业务协议和可选的 HTTP/3 监听。
    pub async fn enabled_web_ports(&self) -> Result<Vec<PublicListenerPort>> {
        let statement = "SELECT p.port, r.kind, COUNT(q.route_id) AS http3
             FROM public_web_ports p JOIN public_routes r ON r.id=p.route_id
             JOIN ingress_port_pool pool ON pool.port=p.port
             JOIN ingress_port_groups g ON g.id=pool.group_id
             LEFT JOIN public_web_ports q ON q.route_id=p.route_id AND q.protocol='udp'
             WHERE p.protocol='tcp' AND r.enabled=1 AND pool.enabled=1 AND g.enabled=1
             AND (g.scope='global' OR (g.scope='account' AND g.assignee=r.owner)
                  OR (g.scope='provider' AND g.assignee=r.provider))
             GROUP BY p.port,r.kind ORDER BY p.port,r.kind";
        native_read!(self, pool, {
            sqlx::query(statement)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    let port = row.try_get::<i64, _>("port")?;
                    let kind = row.try_get_unchecked::<String, _>("kind")?;
                    let kind = match kind.as_str() {
                        "http" => PublicKind::Http,
                        "tcpmux" => PublicKind::Tcpmux,
                        _ => anyhow::bail!("共享端口上的业务类型无效 {kind}"),
                    };
                    let http3 = row.try_get_unchecked::<i64, _>("http3")? != 0;
                    Ok(PublicListenerPort {
                        port: u16::try_from(port)?,
                        kind,
                        http3,
                    })
                })
                .collect()
        })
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

    /// 先按实际 TCP 监听端口缩小候选范围，再交给网关匹配认证和访问策略。
    pub async fn public_routes_for_listener(
        &self,
        host: &str,
        kind: PublicKind,
        port: u16,
    ) -> Result<Vec<PublicRoute>> {
        let statement = self.sql(
            "SELECT r.id,r.owner,r.revision,r.settings,r.password_hash FROM public_routes r
             JOIN public_web_ports p ON p.route_id=r.id AND p.protocol='tcp'
             WHERE r.host=? AND r.kind=? AND p.port=? AND r.enabled=1 LIMIT 128",
        );
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(host)
                .bind(kind.name())
                .bind(i64::from(port))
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
