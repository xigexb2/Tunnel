//! 映射编辑与删除始终限定账号，并重新校验映射两端的设备关系。

use crate::repository::{NativeTransaction, native_transaction};
use crate::{Database, Mapping, validate_mapping};
use anyhow::{Result, ensure};
use tunnel_protocol::proxy_protocol::Version;

pub(crate) mod connection_quota;
mod declarative;
pub(crate) mod lifecycle;
pub(crate) mod model;
pub(crate) mod native_ports;
pub(crate) mod ownership;
pub(crate) mod provider;
mod read;
pub(crate) mod relay_compression;
pub(crate) mod relay_protocol;
pub(crate) mod route_quota;
pub(crate) mod target;
pub mod validation;

impl Database {
    pub(crate) async fn ensure_mapping_label_unique(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        row: &Mapping,
    ) -> Result<()> {
        let provider = if row.provider == crate::SERVER_PROVIDER {
            "server"
        } else {
            row.provider.as_str()
        };
        // 原生入口与访问者穿透共用同一客户端名称空间，避免同一客户端下出现无法区分的业务名称。
        let query = "SELECT 1 FROM account_routes WHERE owner=? AND path<>? AND label=? AND COALESCE(provider,'server')=?
                     UNION ALL
                     SELECT 1 FROM native_routes WHERE owner=? AND path<>? AND label=? AND COALESCE(provider,'server')=?
                     LIMIT 1";
        let found = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(query)))
                .bind(owner)
                .bind(&row.path)
                .bind(&row.label)
                .bind(provider)
                .bind(owner)
                .bind(&row.path)
                .bind(&row.label)
                .bind(provider)
                .fetch_optional(connection)
                .await?
                .is_some()
        });
        ensure!(!found, "同一客户端下穿透业务名称不能重复");
        Ok(())
    }

    /// 创建原生监听映射，在同一事务保存端口占用与配置版本
    pub async fn create_native_mapping(&self, owner: &str, row: &Mapping) -> Result<()> {
        validate_mapping(row)?;
        let mut tx = self.begin_native_write().await?;
        self.insert_native_mapping(&mut tx, owner, row).await?;
        self.record_mapping_write(&mut tx, owner, row, "create")
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn insert_native_mapping(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        row: &Mapping,
    ) -> Result<()> {
        self.verify_route_provider(tx, owner, row).await?;
        self.ensure_mapping_label_unique(tx, owner, row).await?;
        let port = row.port.ok_or_else(|| anyhow::anyhow!("缺少原生端口"))?;
        let statement = self.sql(
            "INSERT INTO native_routes(owner,path,label,note,kind,provider,target,enabled,apply_global_security_group,apply_client_security_group,port,udp_responses,udp_timeout_ms)
             VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        );
        let result = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(&row.path)
                .bind(&row.label)
                .bind(&row.note)
                .bind(&row.kind)
                .bind(provider::client_id(&row.provider))
                .bind(&row.target)
                .bind(i64::from(row.enabled))
                .bind(i64::from(row.apply_global_security_group))
                .bind(i64::from(row.apply_client_security_group))
                .bind(i64::from(port))
                .bind(
                    row.udp_policy
                        .map_or(-1, |policy| i64::from(policy.responses)),
                )
                .bind(
                    row.udp_policy
                        .map_or(-1, |policy| i64::from(policy.timeout_ms)),
                )
                .execute(connection)
                .await?
                .rows_affected()
        });
        ensure!(result == 1, "设备不存在或角色不匹配");
        self.sync_native_port_claim(tx, owner, row).await?;
        if let Some(version) = row.proxy_protocol {
            self.insert_proxy_version(tx, owner, &row.path, version)
                .await?;
        }
        self.save_mapping_target(tx, owner, row).await?;
        self.store_relay_protocol(tx, owner, row).await?;
        Ok(())
    }

    /// 修改原生映射并在提交前同步其端口占用
    pub async fn update_native_mapping(
        &self,
        owner: &str,
        row: &Mapping,
        action: &str,
    ) -> Result<()> {
        validate_mapping(row)?;
        let mut tx = self.begin_native_write().await?;
        self.replace_native_mapping(&mut tx, owner, row).await?;
        self.record_mapping_write(&mut tx, owner, row, action)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn replace_native_mapping(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        row: &Mapping,
    ) -> Result<()> {
        self.verify_route_provider(tx, owner, row).await?;
        self.ensure_mapping_label_unique(tx, owner, row).await?;
        self.check_native_health_in(tx, owner, row).await?;
        let port = row.port.ok_or_else(|| anyhow::anyhow!("缺少原生端口"))?;
        let statement = self.sql(
            "UPDATE native_routes SET label=?,note=?,kind=?,provider=?,target=?,enabled=?,apply_global_security_group=?,apply_client_security_group=?,port=?,udp_responses=?,udp_timeout_ms=?
             WHERE owner=? AND path=?",
        );
        let result = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(&row.label)
                .bind(&row.note)
                .bind(&row.kind)
                .bind(provider::client_id(&row.provider))
                .bind(&row.target)
                .bind(i64::from(row.enabled))
                .bind(i64::from(row.apply_global_security_group))
                .bind(i64::from(row.apply_client_security_group))
                .bind(i64::from(port))
                .bind(
                    row.udp_policy
                        .map_or(-1, |policy| i64::from(policy.responses)),
                )
                .bind(
                    row.udp_policy
                        .map_or(-1, |policy| i64::from(policy.timeout_ms)),
                )
                .bind(owner)
                .bind(&row.path)
                .execute(connection)
                .await?
                .rows_affected()
        });
        ensure!(result == 1, "映射已变化或提供端客户端不属于当前账号");
        self.sync_native_port_claim(tx, owner, row).await?;
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "DELETE FROM native_route_proxy_protocol WHERE owner=? AND path=?",
            )))
            .bind(owner)
            .bind(&row.path)
            .execute(connection)
            .await?;
        });
        if let Some(version) = row.proxy_protocol {
            self.insert_proxy_version(tx, owner, &row.path, version)
                .await?;
        }
        self.save_mapping_target(tx, owner, row).await?;
        self.store_relay_protocol(tx, owner, row).await?;
        Ok(())
    }

    async fn insert_proxy_version(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        path: &str,
        version: Version,
    ) -> Result<()> {
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO native_route_proxy_protocol(owner,path,version) VALUES(?,?,?)",
            )))
            .bind(owner)
            .bind(path)
            .bind(match version {
                Version::V1 => 1_i64,
                Version::V2 => 2_i64,
            })
            .execute(connection)
            .await?;
        });
        Ok(())
    }

    /// 删除账号范围内的原生映射并释放其持久端口占用
    pub async fn delete_native_mapping(&self, owner: &str, path: &str) -> Result<bool> {
        self.delete_mapping_in_store(owner, path, true).await
    }

    /// 更新当前账号映射与目标配置，并持久化相应版本记录
    pub async fn update_mapping(
        &self,
        owner: &str,
        row: &Mapping,
        action: &str,
    ) -> Result<Option<Mapping>> {
        validate_mapping(row)?;
        let mut tx = self.begin_native_write().await?;
        let previous = self.account_mapping_in(&mut tx, owner, &row.path).await?;
        let Some(previous) = previous else {
            return Ok(None);
        };
        if previous == *row {
            return Ok(Some(previous));
        }
        self.replace_mapping(&mut tx, owner, row).await?;
        self.record_mapping_write(&mut tx, owner, row, action)
            .await?;
        tx.commit().await?;
        Ok(Some(previous))
    }

    async fn replace_mapping(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        row: &Mapping,
    ) -> Result<()> {
        self.ensure_native_provider_in(tx, &row.provider).await?;
        self.ensure_mapping_label_unique(tx, owner, row).await?;
        self.lock_visitor_mapping(tx, owner, &row.path).await?;
        self.ensure_visitor_provider(tx, owner, row).await?;
        self.ensure_visitor_transport_change(tx, owner, row).await?;
        let result = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE account_routes SET label=?,note=?,kind=?,provider=?,target=?,enabled=?,apply_global_security_group=?,apply_client_security_group=? \
             WHERE owner=? AND path=? \
             AND EXISTS(SELECT 1 FROM client_owners WHERE client_id=? AND owner=?)",
            )))
            .bind(&row.label)
            .bind(&row.note)
            .bind(&row.kind)
            .bind(&row.provider)
            .bind(&row.target)
            .bind(i64::from(row.enabled))
                .bind(i64::from(row.apply_global_security_group))
                .bind(i64::from(row.apply_client_security_group))
            .bind(owner)
            .bind(&row.path)
            .bind(&row.provider)
            .bind(owner)
            .execute(connection)
            .await?
            .rows_affected()
        });
        ensure!(result == 1, "映射已变化或提供端客户端不属于当前账号");
        self.save_mapping_target(tx, owner, row).await?;
        self.store_relay_protocol(tx, owner, row).await?;
        Ok(())
    }

    /// 按账号和路径删除映射及与其生命周期绑定的配置
    pub async fn delete_mapping(&self, owner: &str, path: &str) -> Result<bool> {
        self.delete_mapping_in_store(owner, path, false).await
    }

    /// 保持安全组写入的锁顺序，解绑、限速清理和删除版本随映射提交。
    async fn delete_mapping_in_store(&self, owner: &str, path: &str, native: bool) -> Result<bool> {
        let mut tx = self.begin_native_security_write(owner).await?;
        let (statement, previous) = if native {
            (
                "DELETE FROM native_routes WHERE owner=? AND path=?",
                self.native_mapping_in(&mut tx, owner, path).await?,
            )
        } else {
            (
                "DELETE FROM account_routes WHERE owner=? AND path=?",
                self.account_mapping_in(&mut tx, owner, path).await?,
            )
        };
        let Some(previous) = previous else {
            return Ok(false);
        };
        let statement = self.sql(statement);
        let removed = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .execute(connection)
                .await?
                .rows_affected()
                == 1
        });
        if removed {
            self.remove_security_binding(&mut tx, owner, path).await?;
            self.remove_mapping_bandwidth(&mut tx, owner, path).await?;
            self.record_mapping_write(&mut tx, owner, &previous, "delete")
                .await?;
        }
        tx.commit().await?;
        Ok(removed)
    }
}
