//! 三种驱动使用各自的类型读取端口池、占用和授权。

use super::{PoolEntry, port_number};
use crate::{Backend, Database, PortPoolEntry, PortScope, repository::Repository};
use anyhow::{Result, ensure};
use sqlx::Row;
use std::collections::HashMap;

const ALLOCATION_ROWS: usize = 2 * u16::MAX as usize;
const SELECT: &str = "SELECT p.port,p.group_id,p.enabled,g.name AS group_name,\
    g.enabled AS group_enabled,g.scope,g.assignee,g.endpoint_id FROM ingress_port_pool p \
    JOIN ingress_port_groups g ON p.group_id=g.id";
const PAGE_SELECT: &str = "SELECT p.port,p.group_id,p.enabled,g.name AS group_name,\
    g.enabled AS group_enabled,g.scope,g.assignee,g.endpoint_id,\
    (EXISTS(SELECT 1 FROM native_port_claims n WHERE n.kind='tcp' AND n.port=p.port) OR \
     EXISTS(SELECT 1 FROM public_web_ports w JOIN public_routes r ON r.id=w.route_id \
            WHERE w.protocol='tcp' AND w.port=p.port AND r.enabled=1)) AS tcp_allocated,\
    (EXISTS(SELECT 1 FROM native_port_claims n WHERE n.kind='udp' AND n.port=p.port) OR \
     EXISTS(SELECT 1 FROM public_web_ports w JOIN public_routes r ON r.id=w.route_id \
            WHERE w.protocol='udp' AND w.port=p.port AND r.enabled=1)) AS udp_allocated \
    FROM ingress_port_pool p JOIN ingress_port_groups g ON p.group_id=g.id";
const FILTER: &str = " WHERE (? = '' OR group_id = ?) \
    AND (? = '' OR COALESCE(endpoint_id,'') = ? OR COALESCE(endpoint_id,'') LIKE ? ESCAPE '!') \
    AND CONCAT('', port) LIKE ? \
    AND (LOWER(CONCAT('', port)) LIKE ? ESCAPE '!' OR LOWER(group_name) LIKE ? ESCAPE '!' \
        OR CASE WHEN group_enabled = 0 THEN '组已停用' WHEN enabled = 0 THEN '已停用' ELSE '已启用' END LIKE ? ESCAPE '!' \
        OR (tcp_allocated AND 'tcp' LIKE ? ESCAPE '!') OR (udp_allocated AND 'udp' LIKE ? ESCAPE '!') \
        OR ((tcp_allocated OR udp_allocated) AND '已分配' LIKE ? ESCAPE '!') \
        OR (NOT tcp_allocated AND NOT udp_allocated AND '空闲' LIKE ? ESCAPE '!')) \
    AND (? = '' OR CASE WHEN group_enabled = 0 THEN 'group_disabled' \
        WHEN enabled = 0 THEN 'disabled' ELSE 'enabled' END = ?) \
    AND (? = '' OR (? = 'tcp' AND tcp_allocated) OR (? = 'udp' AND udp_allocated) \
        OR (? = 'free' AND NOT tcp_allocated AND NOT udp_allocated))";

/// 端口池分页使用的查询条件，空值表示不限制该字段。
pub struct PortPoolFilter<'a> {
    pub group_id: &'a str,
    pub endpoint_id: &'a str,
    pub port: &'a str,
    pub keyword: &'a str,
    pub status: &'a str,
    pub occupation: &'a str,
}

impl PortPoolFilter<'_> {
    pub fn is_valid(&self) -> bool {
        self.group_id.len() <= 36
            && self.endpoint_id.len() <= 36
            && self.port.len() <= 5
            && self.port.bytes().all(|byte| byte.is_ascii_digit())
            && self.keyword.chars().count() <= 100
            && matches!(self.status, "" | "enabled" | "disabled" | "group_disabled")
            && matches!(
                self.occupation,
                "" | "tcp" | "udp" | "free" | "available" | "allocated" | "used" | "occupied"
            )
    }

    pub fn matches_entry(&self, entry: &PortPoolEntry) -> bool {
        let (status, label) = if !entry.group_enabled {
            ("group_disabled", "组已停用")
        } else if !entry.enabled {
            ("disabled", "已停用")
        } else {
            ("enabled", "已启用")
        };
        let port = entry.port.to_string();
        let keyword = self.keyword.to_lowercase();
        (self.group_id.is_empty() || self.group_id == entry.group_id)
            && (self.endpoint_id.is_empty()
                || entry
                    .endpoint_ids
                    .iter()
                    .any(|endpoint| endpoint == self.endpoint_id))
            && (self.status.is_empty() || self.status == status)
            && port.contains(self.port)
            && (port.contains(&keyword)
                || entry.group_name.to_lowercase().contains(&keyword)
                || label.contains(&keyword)
                || (entry.tcp_allocated && "tcp".contains(&keyword))
                || (entry.udp_allocated && "udp".contains(&keyword))
                || ((entry.tcp_allocated || entry.udp_allocated) && "已分配".contains(&keyword))
                || (!entry.tcp_allocated && !entry.udp_allocated && "空闲".contains(&keyword)))
    }
}
const ACCESS: &str = "SELECT p.enabled AS port_enabled,g.enabled AS group_enabled,g.scope,g.assignee \
    FROM ingress_port_pool p JOIN ingress_port_groups g ON p.group_id=g.id WHERE p.port=?";
const OCCUPATION: &str = "SELECT port,kind FROM native_port_claims \
    UNION SELECT w.port,w.protocol AS kind FROM public_web_ports w \
    JOIN public_routes r ON r.id=w.route_id WHERE r.enabled=1 LIMIT 131071";
const NATIVE_MAPPING_PORTS: &str = "SELECT port FROM native_routes WHERE kind=?";
const PROVIDERS: &str = "SELECT d.id,o.owner,d.label FROM clients d JOIN client_owners o ON d.id=o.client_id \
    ORDER BY o.owner,d.id LIMIT 1000";
const PROVIDER_EXISTS: &str = "SELECT o.client_id FROM clients d JOIN client_owners o ON o.client_id=d.id \
    WHERE d.id=?";

// MySQL 的二进制排序规则把文本结果标记为字节类型，驱动仍验证 UTF-8。
macro_rules! read_driver {
    ($database:ident, $pool:ident, $text:ident, $operation:expr) => {
        match &$database.repository {
            Repository::Sqlite(repository) => {
                let $pool = &repository.read;
                macro_rules! $text {
                    ($row:expr, $column:expr) => {
                        $row.try_get::<String, _>($column)?
                    };
                }
                $operation
            }
            Repository::Postgres(repository) => {
                let $pool = &repository.pool;
                macro_rules! $text {
                    ($row:expr, $column:expr) => {
                        $row.try_get::<String, _>($column)?
                    };
                }
                $operation
            }
            Repository::Mysql(repository) => {
                let $pool = &repository.pool;
                macro_rules! $text {
                    ($row:expr, $column:expr) => {
                        $row.try_get_unchecked::<String, _>($column)?
                    };
                }
                $operation
            }
        }
    };
}

macro_rules! pool_entry {
    ($row:ident, $text:ident) => {{
        let ids = crate::resources::decode_endpoint_ids($row.try_get_unchecked("endpoint_id")?);
        PoolEntry {
            view: PortPoolEntry {
                port: port_number($row.try_get("port")?)?,
                group_id: $text!($row, "group_id"),
                group_name: $text!($row, "group_name"),
                enabled: $row.try_get::<i64, _>("enabled")? != 0,
                group_enabled: $row.try_get::<i64, _>("group_enabled")? != 0,
                endpoint_id: ids.first().cloned(),
                endpoint_ids: ids,
                tcp_allocated: false,
                udp_allocated: false,
            },
            scope: PortScope::parse(&$text!($row, "scope"))?,
            assignee: $text!($row, "assignee"),
        }
    }};
}

impl Database {
    pub(crate) async fn port_provider_rows(&self) -> Result<Vec<(String, String, String)>> {
        let database = self;
        read_driver!(database, pool, text, {
            sqlx::query(PROVIDERS)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| Ok((text!(row, "id"), text!(row, "owner"), text!(row, "label"))))
                .collect()
        })
    }

    pub(crate) async fn port_provider_exists(&self, id: &str) -> Result<bool> {
        let statement = self.sql(PROVIDER_EXISTS);
        macro_rules! exists {
            ($pool:expr) => {
                sqlx::query(sqlx::AssertSqlSafe(&*statement))
                    .bind(id)
                    .fetch_optional($pool)
                    .await?
                    .is_some()
            };
        }
        Ok(match &self.repository {
            Repository::Sqlite(repository) => exists!(&repository.read),
            Repository::Postgres(repository) => exists!(&repository.pool),
            Repository::Mysql(repository) => exists!(&repository.pool),
        })
    }

    pub(crate) async fn list_port_pool(&self) -> Result<Vec<PoolEntry>> {
        let database = self;
        let statement = format!("{SELECT} ORDER BY p.port");
        read_driver!(database, pool, text, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| Ok(pool_entry!(row, text)))
                .collect()
        })
    }

    /// 返回已启用原生映射和 Web 路由持久占用的端口，标志依次表示 TCP 和 UDP。
    /// 端口从资源池移除后，只要原生映射仍保留端口声明，就会包含该端口。
    pub async fn port_occupation(&self) -> Result<HashMap<u16, (bool, bool)>> {
        let database = self;
        read_driver!(database, pool, text, {
            let rows = sqlx::query(OCCUPATION).fetch_all(pool).await?;
            ensure!(rows.len() <= ALLOCATION_ROWS, "端口占用记录超出范围");
            let mut ports = HashMap::<u16, (bool, bool)>::new();
            for row in rows {
                let flags = ports.entry(port_number(row.try_get("port")?)?).or_default();
                match text!(row, "kind").as_str() {
                    "tcp" => flags.0 = true,
                    "udp" => flags.1 = true,
                    _ => {}
                }
            }
            Ok(ports)
        })
    }

    /// 返回指定协议已配置的原生映射端口，包括当前停用映射保留的端口。
    pub(crate) async fn read_native_mapping_ports(&self, kind: &str) -> Result<Vec<u16>> {
        let database = self;
        let statement = self.sql(NATIVE_MAPPING_PORTS);
        read_driver!(database, pool, _text, {
            let rows = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(kind)
                .fetch_all(pool)
                .await?;
            let mut ports = Vec::with_capacity(rows.len());
            for row in rows {
                ports.push(port_number(row.try_get("port")?)?);
            }
            Ok(ports)
        })
    }

    pub(crate) async fn port_access(&self, port: u16) -> Result<Option<(PortScope, String, bool)>> {
        let database = self;
        let statement = self.sql(ACCESS);
        read_driver!(database, pool, text, {
            let row = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(i64::from(port))
                .fetch_optional(pool)
                .await?;
            row.map(|row| {
                Ok((
                    PortScope::parse(&text!(row, "scope"))?,
                    text!(row, "assignee"),
                    row.try_get::<i64, _>("port_enabled")? != 0
                        && row.try_get::<i64, _>("group_enabled")? != 0,
                ))
            })
            .transpose()
        })
    }

    pub async fn port_pool_entry(&self, port: u16) -> Result<Option<PortPoolEntry>> {
        let database = self;
        let statement = format!("{PAGE_SELECT} WHERE p.port=?");
        let statement = self.adapt_sql(&statement);
        read_driver!(database, pool, text, {
            let row = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(i64::from(port))
                .fetch_optional(pool)
                .await?;
            row.map(|row| {
                let mut entry = pool_entry!(row, text).view;
                entry.tcp_allocated = row.try_get("tcp_allocated")?;
                entry.udp_allocated = row.try_get("udp_allocated")?;
                Ok(entry)
            })
            .transpose()
        })
    }

    /// 返回筛选后的总数与本页记录，调用方持有映射读锁。
    pub async fn port_pool_page(
        &self,
        page: u32,
        page_size: u32,
        filter: PortPoolFilter<'_>,
    ) -> Result<(i64, i64, Vec<PortPoolEntry>)> {
        ensure!(page > 0 && (1..=100).contains(&page_size), "分页参数无效");
        ensure!(filter.is_valid(), "端口筛选参数无效");
        // available、allocated、used 和 occupied 依赖运行时探测，必须由管理层在探测后筛选。
        ensure!(
            matches!(filter.occupation, "" | "tcp" | "udp" | "free"),
            "端口实际状态须经过运行时探测"
        );
        let database = self;
        let port_pattern = format!("%{}%", filter.port);
        let keyword = filter.keyword.to_lowercase();
        // 将通配符作为普通字符匹配，避免扩大用户输入的匹配范围。
        let keyword_pattern = format!(
            "%{}%",
            keyword
                .replace('!', "!!")
                .replace('%', "!%")
                .replace('_', "!_")
        );
        let endpoint_pattern = format!(
            "%\"{}\"%",
            filter
                .endpoint_id
                .replace('!', "!!")
                .replace('%', "!%")
                .replace('_', "!_")
        );
        let kind = if matches!(self.backend, Backend::Mysql) {
            "SIGNED"
        } else {
            "BIGINT"
        };
        let filtered = format!("FROM ({PAGE_SELECT}) p{FILTER}");
        let count = format!("SELECT CAST(COUNT(*) AS {kind}) {filtered}");
        let select = format!("SELECT * {filtered} ORDER BY port LIMIT ? OFFSET ?");
        let count = self.adapt_sql(&count);
        let select = self.adapt_sql(&select);
        read_driver!(database, pool, text, {
            let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(&*count))
                .bind(filter.group_id)
                .bind(filter.group_id)
                .bind(filter.endpoint_id)
                .bind(filter.endpoint_id)
                .bind(&endpoint_pattern)
                .bind(&port_pattern)
                .bind(&keyword_pattern)
                .bind(&keyword_pattern)
                .bind(&keyword_pattern)
                .bind(&keyword_pattern)
                .bind(&keyword_pattern)
                .bind(&keyword_pattern)
                .bind(&keyword_pattern)
                .bind(filter.status)
                .bind(filter.status)
                .bind(filter.occupation)
                .bind(filter.occupation)
                .bind(filter.occupation)
                .bind(filter.occupation)
                .fetch_one(pool)
                .await?;
            let size = i64::from(page_size);
            let page = i64::from(page).min(((total + size - 1) / size).max(1));
            let rows = sqlx::query(sqlx::AssertSqlSafe(&*select))
                .bind(filter.group_id)
                .bind(filter.group_id)
                .bind(filter.endpoint_id)
                .bind(filter.endpoint_id)
                .bind(&endpoint_pattern)
                .bind(&port_pattern)
                .bind(&keyword_pattern)
                .bind(&keyword_pattern)
                .bind(&keyword_pattern)
                .bind(&keyword_pattern)
                .bind(&keyword_pattern)
                .bind(&keyword_pattern)
                .bind(&keyword_pattern)
                .bind(filter.status)
                .bind(filter.status)
                .bind(filter.occupation)
                .bind(filter.occupation)
                .bind(filter.occupation)
                .bind(filter.occupation)
                .bind(size)
                .bind((page - 1) * size)
                .fetch_all(pool)
                .await?;
            let entries = rows
                .into_iter()
                .map(|row| {
                    let mut entry = pool_entry!(row, text).view;
                    entry.tcp_allocated = row.try_get("tcp_allocated")?;
                    entry.udp_allocated = row.try_get("udp_allocated")?;
                    Ok(entry)
                })
                .collect::<sqlx::Result<_>>()?;
            Ok((page, total, entries))
        })
    }
}
