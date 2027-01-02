//! 设备目录、网关启动与访问请求从原生数据库读取映射。

use super::relay_protocol;
use crate::{
    Client, Database, Mapping,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::Result;
use std::collections::HashMap;
mod row;

use row::{BackendRow, NativeMapping, VisitorMapping};

const MAPPING_FILTER: &str = " WHERE r.owner=? AND r.path=?";
const CLIENT_FILTER: &str = "SELECT 1 FROM client_owners WHERE owner=? AND client_id=?";
const DEVICES: &str = "SELECT d.id,d.label,d.note,d.apply_global_security_group,t.state_value AS client_type,
    COALESCE((SELECT r.updated_at FROM device_rotation_operations r
        WHERE r.device=d.id AND r.status IN ('waiting_client','verifying','needs_attention') LIMIT 1),0) AS rotate,
    COALESCE(a.profile_id,'') AS mqtt_profile, COALESCE(a.authentication,'') AS mqtt_authentication
    FROM clients d JOIN client_owners o ON o.client_id=d.id
    LEFT JOIN client_mqtt_access a ON a.client_id=d.id";
const ALL_DEVICES_FOR_WAF: &str = "SELECT d.id,d.label,d.note,d.apply_global_security_group,t.state_value AS client_type,
    COALESCE((SELECT r.updated_at FROM device_rotation_operations r
        WHERE r.device=d.id AND r.status IN ('waiting_client','verifying','needs_attention') LIMIT 1),0) AS rotate,
    COALESCE(a.profile_id,'') AS mqtt_profile, COALESCE(a.authentication,'') AS mqtt_authentication
    FROM clients d LEFT JOIN client_mqtt_access a ON a.client_id=d.id";
const VISITOR_MAPPING: &str =
    "SELECT r.*,g.expires_at AS grant_expiry,COALESCE(t.protocol,'') AS relay_protocol,
    COALESCE(c.enabled,-1) AS relay_compression,COALESCE(m.applied_revision,0) AS runtime_revision,
    COALESCE(x.settings,'{}') AS target_settings
    FROM client_owners o
    INNER JOIN account_routes r ON r.owner=o.owner
    LEFT JOIN account_route_targets x ON x.owner=r.owner AND x.path=r.path
    LEFT JOIN account_route_relay_protocols t ON t.owner=r.owner AND t.path=r.path
    LEFT JOIN account_route_relay_compression c ON c.owner=r.owner AND c.path=r.path
    LEFT JOIN mapping_config_changes m ON m.owner=r.owner AND m.path=r.path
    JOIN visitor_access a ON a.owner=r.owner AND a.path=r.path AND a.visitor=o.client_id
    LEFT JOIN private_access_grants g ON g.owner=r.owner AND g.path=r.path AND g.visitor=o.client_id
        AND r.kind IN ('stcp','sudp','xtcp')
    WHERE o.client_id=? AND r.path=? AND r.kind=? AND r.enabled=1
        AND r.provider<>o.client_id AND a.enabled=1
        AND (g.visitor IS NULL OR (g.revoked=0 AND g.starts_at<=? AND g.expires_at>?))";

impl Database {
    pub(super) async fn native_mapping_in(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        path: &str,
    ) -> Result<Option<Mapping>> {
        let query = format!("{}{MAPPING_FILTER}", relay_protocol::NATIVE_SELECT);
        let statement = self.adapt_sql(&query);
        let row = native_transaction!(tx, connection, {
            sqlx::query_as::<_, NativeMapping>(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_optional(connection)
                .await?
        });
        Ok(row.map(|NativeMapping(mapping, _)| mapping))
    }

    pub(crate) async fn account_mapping_in(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        path: &str,
    ) -> Result<Option<Mapping>> {
        let query = format!("{}{MAPPING_FILTER}", relay_protocol::ACCOUNT_SELECT);
        let statement = self.adapt_sql(&query);
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_optional(connection)
                .await?
        }))
    }

    /// 读取指定账号拥有的全部客户端记录
    pub async fn clients(&self, owner: &str) -> Result<Vec<Client>> {
        let query = format!(
            "{DEVICES} {} WHERE o.owner=? AND NOT EXISTS (SELECT 1 FROM ingress_endpoint_nodes e WHERE e.id=d.id) ORDER BY d.label,d.id LIMIT 500",
            self.client_type_join()
        );
        let statement = self.adapt_sql(&query);
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(crate::device_key::client_type::NAMESPACE.as_bytes())
                .bind(owner)
                .fetch_all(pool)
                .await?
        }))
    }

    /// 为管理员 WAF 规则关联读取所有客户端，避免把普通账号可见范围误当成全局安全配置范围。
    pub async fn clients_for_waf(&self) -> Result<Vec<Client>> {
        let query = format!(
            "{ALL_DEVICES_FOR_WAF} {} WHERE NOT EXISTS (SELECT 1 FROM ingress_endpoint_nodes e WHERE e.id=d.id) ORDER BY d.label,d.id LIMIT 2049",
            self.client_type_join()
        );
        let statement = self.adapt_sql(&query);
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(crate::device_key::client_type::NAMESPACE.as_bytes())
                .fetch_all(pool)
                .await?
        }))
    }

    /// 从标签与客户端编号组成的游标之后按稳定顺序读取一批客户端
    pub async fn client_batch(
        &self,
        owner: &str,
        cursor: &(String, String),
        limit: i64,
    ) -> Result<Vec<Client>> {
        let query = format!(
            "{DEVICES} {} WHERE o.owner=? AND NOT EXISTS (SELECT 1 FROM ingress_endpoint_nodes e WHERE e.id=d.id) AND (d.label>? OR (d.label=? AND d.id>?)) ORDER BY d.label,d.id LIMIT ?",
            self.client_type_join()
        );
        let statement = self.adapt_sql(&query);
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(crate::device_key::client_type::NAMESPACE.as_bytes())
                .bind(owner)
                .bind(&cursor.0)
                .bind(&cursor.0)
                .bind(&cursor.1)
                .bind(limit)
                .fetch_all(pool)
                .await?
        }))
    }

    /// 按账号和路径读取映射，可返回访问端映射或原生监听映射
    pub async fn mapping(&self, owner: &str, path: &str) -> Result<Option<Mapping>> {
        let query = format!("{}{MAPPING_FILTER}", relay_protocol::NATIVE_SELECT);
        let statement = self.adapt_sql(&query);
        let native = native_read!(self, pool, {
            sqlx::query_as::<_, NativeMapping>(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_optional(pool)
                .await?
        });
        match native {
            Some(NativeMapping(row, _)) => Ok(Some(row)),
            None => self.account_mapping(owner, path).await,
        }
    }

    /// 读取指定账号下由访问端监听的映射
    pub(crate) async fn account_mapping(&self, owner: &str, path: &str) -> Result<Option<Mapping>> {
        let query = format!("{}{MAPPING_FILTER}", relay_protocol::ACCOUNT_SELECT);
        let statement = self.adapt_sql(&query);
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_optional(pool)
                .await?
        }))
    }

    /// 读取当前账号配置的映射集合
    pub async fn mappings(&self, owner: &str) -> Result<Vec<Mapping>> {
        let query = format!(
            "{} WHERE r.owner=? ORDER BY r.path LIMIT 500",
            relay_protocol::ACCOUNT_SELECT,
        );
        let statement = self.adapt_sql(&query);
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .fetch_all(pool)
                .await?
        }))
    }

    /// 读取指定账号下的原生监听映射
    pub async fn native_mappings(&self, owner: &str) -> Result<Vec<Mapping>> {
        let query = format!(
            "{} WHERE r.owner=? ORDER BY r.path LIMIT 500",
            relay_protocol::NATIVE_SELECT,
        );
        let statement = self.adapt_sql(&query);
        let rows: Vec<NativeMapping> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .fetch_all(pool)
                .await?
        });
        Ok(rows.into_iter().map(|NativeMapping(row, _)| row).collect())
    }

    /// 分批读取全库已启用的原生监听映射，供网关恢复
    pub async fn enabled_native_mappings(&self, offset: i64) -> Result<Vec<(Mapping, String)>> {
        let query = format!(
            "{} WHERE r.enabled=1 ORDER BY r.kind,r.port LIMIT 256 OFFSET ?",
            relay_protocol::NATIVE_SELECT,
        );
        let statement = self.adapt_sql(&query);
        let rows: Vec<NativeMapping> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(offset)
                .fetch_all(pool)
                .await?
        });
        Ok(rows
            .into_iter()
            .map(|NativeMapping(row, owner)| (row, owner))
            .collect())
    }

    /// 按客户端与映射路径查找其可提供的目标
    pub async fn find_mapping(
        &self,
        path: &str,
        visitor: &str,
        kind: &str,
        now: i64,
    ) -> Result<Option<(Mapping, String, Option<i64>)>> {
        let statement = self.sql(VISITOR_MAPPING);
        let row: Option<VisitorMapping> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(visitor)
                .bind(path)
                .bind(kind)
                .bind(now)
                .bind(now)
                .fetch_optional(pool)
                .await?
        });
        Ok(row.map(|VisitorMapping(mapping, owner, expiry)| (mapping, owner, expiry)))
    }

    /// 校验指定客户端是否归属当前账号
    pub async fn owns_client(&self, owner: &str, client: &str) -> Result<bool> {
        let statement = self.sql(CLIENT_FILTER);
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(client)
                .fetch_optional(pool)
                .await?
                .is_some()
        }))
    }

    /// 检查同协议服务端监听端口能否分配给指定映射
    pub async fn native_port_available(&self, owner: &str, row: &Mapping) -> Result<bool> {
        if !row.enabled {
            return Ok(true);
        }
        let statement = self.sql(
            "SELECT 1 FROM native_port_claims WHERE kind=? AND port=? AND (owner<>? OR path<>?)",
        );
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(&row.kind)
                .bind(row.port.map(i64::from))
                .bind(owner)
                .bind(&row.path)
                .fetch_optional(pool)
                .await?
                .is_none()
        }))
    }

    /// 批量读取当前映射列表的附加提供端，单批最多 3500 项。
    pub async fn native_mapping_providers(
        &self,
        owner: &str,
    ) -> Result<HashMap<String, Vec<String>>> {
        let statement = self.sql(
            "SELECT b.path,COALESCE(b.provider,'server') AS provider FROM native_route_backends b
             JOIN (SELECT owner,path FROM native_routes WHERE owner=? ORDER BY path LIMIT 500) r
             ON b.owner=r.owner AND b.path=r.path",
        );
        let rows: Vec<BackendRow> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .fetch_all(pool)
                .await?
        });
        let mut providers: HashMap<String, Vec<String>> = HashMap::new();
        for BackendRow(path, provider) in rows {
            providers.entry(path).or_default().push(provider);
        }
        Ok(providers)
    }
}
