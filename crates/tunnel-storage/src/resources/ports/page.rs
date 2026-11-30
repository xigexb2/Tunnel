//! 管理视图按端口号稳定分页，只读取当前页的协议占用

use super::{PoolEntry, PortPoolEntry};
use crate::Database;
use anyhow::{Result, ensure};
use sqlx::{FromRow, Row};

const FILTER: &str = " WHERE (? = '' OR p.group_id = ?) AND (? = '' OR CONCAT('', p.port) LIKE ?)";
const PAGE_SELECT: &str = "SELECT p.port,p.group_id,p.enabled,g.name AS group_name,\
    g.enabled AS group_enabled,g.scope,g.assignee,\
    CASE WHEN EXISTS(SELECT 1 FROM native_port_claims n WHERE n.kind='tcp' AND n.port=p.port) THEN 1 ELSE 0 END AS tcp_allocated,\
    CASE WHEN EXISTS(SELECT 1 FROM native_port_claims n WHERE n.kind='udp' AND n.port=p.port) THEN 1 ELSE 0 END AS udp_allocated \
    FROM ingress_port_pool p JOIN ingress_port_groups g ON p.group_id=g.id";

impl Database {
    /// 返回校正后的页码、筛选后的总数和本页记录，调用方需持有映射读锁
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
        let pattern = format!("%{port}%");
        let count = format!("SELECT COUNT(*) FROM ingress_port_pool p{FILTER}");
        let total: i64 = sqlx::query_scalar(&self.adapt_sql(&count))
            .bind(group_id)
            .bind(group_id)
            .bind(port)
            .bind(&pattern)
            .fetch_one(self.read_pool())
            .await?;
        let size = i64::from(page_size);
        let last_page = ((total + size - 1) / size).max(1);
        let page = i64::from(page).min(last_page);
        let query = format!("{PAGE_SELECT}{FILTER} ORDER BY p.port LIMIT ? OFFSET ?");
        let rows = sqlx::query(&self.adapt_sql(&query))
            .bind(group_id)
            .bind(group_id)
            .bind(port)
            .bind(pattern)
            .bind(size)
            .bind((page - 1) * size)
            .fetch_all(self.read_pool())
            .await?;
        let entries = rows
            .into_iter()
            .map(|row| {
                let mut entry = PoolEntry::from_row(&row)?.view;
                entry.tcp_allocated = row.try_get::<i64, _>("tcp_allocated")? != 0;
                entry.udp_allocated = row.try_get::<i64, _>("udp_allocated")? != 0;
                Ok(entry)
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()?;
        Ok((page, total, entries))
    }
}
