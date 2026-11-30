//! 三种驱动使用各自的类型读取端口池、占用和授权。

use super::{PoolEntry, PortAccess, port_number};
use crate::{Backend, Database, PortPoolEntry, PortScope, repository::Repository};
use anyhow::{Result, ensure};
use sqlx::Row;
use std::collections::HashMap;

const ALLOCATION_ROWS: usize = 2 * u16::MAX as usize;
const SELECT: &str = "SELECT p.port,p.group_id,p.enabled,g.name AS group_name,\
    g.enabled AS group_enabled,g.scope,g.assignee FROM ingress_port_pool p \
    JOIN ingress_port_groups g ON p.group_id=g.id";
const PAGE_SELECT: &str = "SELECT p.port,p.group_id,p.enabled,g.name AS group_name,\
    g.enabled AS group_enabled,g.scope,g.assignee,\
    EXISTS(SELECT 1 FROM native_port_claims n WHERE n.kind='tcp' AND n.port=p.port) AS tcp_allocated,\
    EXISTS(SELECT 1 FROM native_port_claims n WHERE n.kind='udp' AND n.port=p.port) AS udp_allocated \
    FROM ingress_port_pool p JOIN ingress_port_groups g ON p.group_id=g.id";
const FILTER: &str = " WHERE (? = '' OR p.group_id = ?) AND (? = '' OR CONCAT('', p.port) LIKE ?)";
const ACCESS: &str = "SELECT q.pool_required,p.enabled AS port_enabled,g.enabled AS group_enabled,g.scope,g.assignee \
    FROM ingress_port_policy q LEFT JOIN ingress_port_pool p ON p.port=? \
    LEFT JOIN ingress_port_groups g ON p.group_id=g.id WHERE q.id=1";
const OCCUPATION: &str = "SELECT port,kind FROM native_port_claims LIMIT 131071";
const REQUIRED: &str = "SELECT pool_required FROM ingress_port_policy WHERE id=1";
const PROVIDERS: &str = "SELECT d.id,o.owner,d.label FROM devices d JOIN device_owners o ON d.id=o.device \
    WHERE d.role='provider' ORDER BY o.owner,d.id LIMIT 1000";
const PROVIDER_EXISTS: &str = "SELECT o.device FROM devices d JOIN device_owners o ON o.device=d.id \
    WHERE d.id=? AND d.role='provider'";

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
    ($row:ident, $text:ident) => {
        PoolEntry {
            view: PortPoolEntry {
                port: port_number($row.try_get("port")?)?,
                group_id: $text!($row, "group_id"),
                group_name: $text!($row, "group_name"),
                enabled: $row.try_get::<i64, _>("enabled")? != 0,
                group_enabled: $row.try_get::<i64, _>("group_enabled")? != 0,
                tcp_allocated: false,
                udp_allocated: false,
            },
            scope: PortScope::parse(&$text!($row, "scope"))?,
            assignee: $text!($row, "assignee"),
        }
    };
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
                sqlx::query(&statement)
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
            sqlx::query(&statement)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| Ok(pool_entry!(row, text)))
                .collect()
        })
    }

    pub(crate) async fn port_occupation(&self) -> Result<HashMap<u16, (bool, bool)>> {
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

    pub async fn port_pool_required(&self) -> Result<bool> {
        let required: i64 = match &self.repository {
            Repository::Sqlite(repository) => {
                sqlx::query_scalar(REQUIRED)
                    .fetch_one(&repository.read)
                    .await?
            }
            Repository::Postgres(repository) => {
                sqlx::query_scalar(REQUIRED)
                    .fetch_one(&repository.pool)
                    .await?
            }
            Repository::Mysql(repository) => {
                sqlx::query_scalar(REQUIRED)
                    .fetch_one(&repository.pool)
                    .await?
            }
        };
        Ok(required != 0)
    }

    pub(crate) async fn port_access(&self, port: u16) -> Result<PortAccess> {
        let database = self;
        let statement = self.sql(ACCESS);
        read_driver!(database, pool, text, {
            let row = sqlx::query(&statement)
                .bind(i64::from(port))
                .fetch_one(pool)
                .await?;
            let permit =
                if let Some(port_enabled) = row.try_get::<Option<i64>, _>("port_enabled")? {
                    Some((
                        PortScope::parse(&text!(row, "scope"))?,
                        text!(row, "assignee"),
                        port_enabled != 0 && row.try_get::<i64, _>("group_enabled")? != 0,
                    ))
                } else {
                    None
                };
            Ok(PortAccess {
                permit,
                required: row.try_get::<i64, _>("pool_required")? != 0,
            })
        })
    }

    /// 返回筛选后的总数与本页记录，调用方持有映射读锁。
    pub async fn port_pool_page(
        &self,
        page: u32,
        page_size: u32,
        group_id: &str,
        port: &str,
    ) -> Result<(i64, i64, Vec<PortPoolEntry>)> {
        ensure!(page > 0 && (1..=100).contains(&page_size), "分页参数无效");
        ensure!(
            group_id.len() <= 36
                && port.len() <= 5
                && port.bytes().all(|byte| byte.is_ascii_digit()),
            "端口筛选参数无效"
        );
        let database = self;
        let pattern = format!("%{port}%");
        let kind = if matches!(self.backend, Backend::Mysql) {
            "SIGNED"
        } else {
            "BIGINT"
        };
        let count = format!("SELECT CAST(COUNT(*) AS {kind}) FROM ingress_port_pool p{FILTER}");
        let select = format!("{PAGE_SELECT}{FILTER} ORDER BY p.port LIMIT ? OFFSET ?");
        let count = self.adapt_sql(&count);
        let select = self.adapt_sql(&select);
        read_driver!(database, pool, text, {
            let total: i64 = sqlx::query_scalar(&count)
                .bind(group_id)
                .bind(group_id)
                .bind(port)
                .bind(&pattern)
                .fetch_one(pool)
                .await?;
            let size = i64::from(page_size);
            let page = i64::from(page).min(((total + size - 1) / size).max(1));
            let rows = sqlx::query(&select)
                .bind(group_id)
                .bind(group_id)
                .bind(port)
                .bind(pattern)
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
