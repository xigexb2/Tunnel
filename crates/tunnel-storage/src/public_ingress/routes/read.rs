//! 网关转发、健康检查和管理台通过原生连接查询公网路由。

use super::socket_route_key;
use crate::{
    Backend, Database, PublicKind, PublicListenerPort, PublicRoute, repository::native_read,
};
use anyhow::{Context, Result, ensure};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use std::collections::HashSet;
use tunnel_protocol::endpoint_port_status::Protocol;

macro_rules! route_row {
    ($driver_row:ty, $text:ident) => {
        impl FromRow<'_, $driver_row> for PublicRoute {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                let settings: String = row.$text("settings")?;
                let config = super::settings::decode(&settings).map_err(|source| {
                    sqlx::Error::ColumnDecode {
                        index: "settings".into(),
                        source: source.into(),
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
    /// 读取账号下当前保存的公网路由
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

    /// 为管理员 WAF 规则关联读取所有公网路由的受控配置快照。
    ///
    /// WAF 规则库属于服务端安全配置，不能沿用普通账号的路由可见性，
    /// 但返回数量仍与规则关联上限一致，避免管理台选项接口无界加载。
    pub async fn public_routes_for_waf(&self) -> Result<Vec<PublicRoute>> {
        let statement = self.sql(
            "SELECT id,owner,revision,settings,password_hash FROM public_routes \
             ORDER BY owner,host,id LIMIT 4097",
        );
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .fetch_all(pool)
                .await?
        }))
    }

    /// 按账号及编号读取一条公网路由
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

    /// 启动时只读校验所有已保存路由与端口池关联，禁止静默跳过缺少端口的旧配置。
    pub async fn validate_public_route_ports(&self) -> Result<()> {
        let statement = self.sql(
            "SELECT r.id,r.settings,r.provider,r.route_key,t.port AS tcp,u.port AS udp FROM public_routes r
             LEFT JOIN public_web_ports t ON t.route_id=r.id AND t.protocol='tcp'
             LEFT JOIN public_web_ports u ON u.route_id=r.id AND u.protocol='udp'
             WHERE r.id>? ORDER BY r.id LIMIT 128",
        );
        let mut after = String::new();
        loop {
            let count = native_read!(self, pool, {
                let rows = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                    .bind(&after)
                    .fetch_all(pool)
                    .await?;
                for row in &rows {
                    after = row.try_get_unchecked("id")?;
                    let settings: String = row.try_get_unchecked("settings")?;
                    let config = super::settings::decode(&settings)
                        .with_context(|| format!("业务路由 {after} 配置无效"))?;
                    let provider: Option<String> = row.try_get_unchecked("provider")?;
                    crate::mappings::provider::validate_public(&config)
                        .with_context(|| format!("业务路由 {after} 的目标配置无效"))?;
                    ensure!(
                        provider.as_deref()
                            == crate::mappings::provider::client_id(&config.provider),
                        "业务路由 {after} 的目标与设备归属不一致，已保留原始数据"
                    );
                    config.validate_listener_port().with_context(|| {
                        format!("业务路由 {after} 缺少有效端口，不支持当前数据格式")
                    })?;
                    ensure!(
                        super::route_key(&config)?
                            == row.try_get_unchecked::<String, _>("route_key")?,
                        "业务路由 {after} 的匹配键与当前规则不一致，已保留原始数据"
                    );
                    let port = config.listener_port().map(i64::from);
                    let protocols = config.listener_protocols();
                    ensure!(
                        port.filter(|_| protocols.contains(&Protocol::Tcp))
                            == row.try_get::<Option<i64>, _>("tcp")?
                            && port.filter(|_| protocols.contains(&Protocol::Udp))
                                == row.try_get::<Option<i64>, _>("udp")?,
                        "业务路由 {after} 的端口记录不完整或格式不受支持，已保留原始数据"
                    );
                }
                rows.len()
            });
            if count < 128 {
                return Ok(());
            }
        }
    }

    /// 管理台批量核对账号下仍有授权的已启用路由，不能以共享端口已监听代替授权。
    pub async fn permitted_public_route_ids(&self, owner: &str) -> Result<HashSet<String>> {
        // 端口组变更归属后，旧路由即使仍启用，也不能继续接收监听和证书授权。
        let selected = match self.backend {
            Backend::Sqlite => "json_extract(r.settings,'$.ingress_endpoints')",
            Backend::Postgres => "CAST(r.settings AS jsonb)->>'ingress_endpoints'",
            Backend::Mysql => "JSON_UNQUOTE(JSON_EXTRACT(r.settings,'$.ingress_endpoints'))",
        };
        let statement = format!(
            "SELECT r.id,g.endpoint_id,{selected} AS selected FROM public_routes r
             JOIN public_web_ports p ON p.route_id=r.id
             JOIN ingress_port_pool pool ON pool.port=p.port
             JOIN ingress_port_groups g ON g.id=pool.group_id
             WHERE r.owner=? AND r.enabled=1 AND {}",
            self.route_grant_condition()
        );
        let statement = self.adapt_sql(&statement);
        Ok(native_read!(self, pool, {
            let rows = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .fetch_all(pool)
                .await?;
            let mut permitted = HashSet::new();
            for row in rows {
                let assigned =
                    crate::resources::decode_endpoint_ids(row.try_get_unchecked("endpoint_id")?);
                let requested =
                    crate::resources::decode_endpoint_ids(row.try_get_unchecked("selected")?);
                if assigned.is_empty() == requested.is_empty()
                    && requested.iter().all(|id| assigned.contains(id))
                {
                    permitted.insert(row.try_get_unchecked::<String, _>("id")?);
                }
            }
            permitted
        }))
    }

    /// 查询共享端口的 TCP 业务协议和可选的 HTTP/3 监听。
    pub async fn enabled_web_ports(&self) -> Result<Vec<PublicListenerPort>> {
        // 选择了 Endpoint 的路由由 Endpoint 自己监听，服务端共享监听不能抢占端口。
        let endpoint_free = match self.backend {
            Backend::Sqlite => {
                "COALESCE(json_array_length(json_extract(r.settings,'$.ingress_endpoints')),0)=0"
            }
            Backend::Postgres => {
                "COALESCE(jsonb_array_length(CAST(r.settings AS jsonb)->'ingress_endpoints'),0)=0"
            }
            Backend::Mysql => {
                "COALESCE(JSON_LENGTH(JSON_EXTRACT(r.settings,'$.ingress_endpoints')),0)=0"
            }
        };
        let statement = format!(
            "SELECT p.port, r.kind, COUNT(q.route_id) AS http3
             FROM public_web_ports p JOIN public_routes r ON r.id=p.route_id
             JOIN ingress_port_pool pool ON pool.port=p.port
             JOIN ingress_port_groups g ON g.id=pool.group_id
             LEFT JOIN public_web_ports q ON q.route_id=p.route_id AND q.protocol='udp'
             WHERE p.protocol='tcp' AND r.enabled=1 AND g.endpoint_id IS NULL AND {endpoint_free} AND {}
             GROUP BY p.port,r.kind ORDER BY p.port,r.kind",
            self.route_grant_condition()
        );
        native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(statement.as_str()))
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    let port = row.try_get::<i64, _>("port")?;
                    let kind = row.try_get_unchecked::<String, _>("kind")?;
                    let kind = match kind.as_str() {
                        "http" => PublicKind::Http,
                        "https" => PublicKind::Https,
                        "ws" => PublicKind::Ws,
                        "wss" => PublicKind::Wss,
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

    /// 按 WebSocket 入口路由键查找实际连接使用的配置
    pub async fn public_socket_route(
        &self,
        host: &str,
        kind: PublicKind,
        port: u16,
        path: &str,
    ) -> Result<Option<PublicRoute>> {
        let key = socket_route_key(port, path, None)?;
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

    /// 查询拥有指定域名的账号，供路由归属验证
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
