//! 声明式清单在同一事务内提交，普通映射 API 共用相同的设备归属校验。

use super::{Database, Mapping, validate_mapping};
use anyhow::Result;

impl Database {
    pub async fn owns_visitor(&self, owner: &str, visitor: &str) -> Result<bool> {
        let owned = sqlx::query_scalar::<_, String>(&self.sql(
            "SELECT d.id FROM devices d JOIN device_owners o ON o.device=d.id \
             WHERE o.owner=? AND d.id=? AND d.role='visitor'",
        ))
        .bind(owner)
        .bind(visitor)
        .fetch_optional(self.read_pool())
        .await?;
        Ok(owned.is_some())
    }

    /// 按设备固定排序，保障访问授权调整后旧预览失效。
    pub async fn mapping_visitor_configuration(
        &self,
        owner: &str,
        path: &str,
    ) -> Result<Vec<(String, i64, i64, String)>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT visitor,enabled,additional,listen_addr FROM visitor_access \
             WHERE owner=? AND path=? ORDER BY visitor",
        ))
        .bind(owner)
        .bind(path)
        .fetch_all(self.read_pool())
        .await?)
    }

    /// 调用方持有映射写锁，已经验证基线及完成全部原生端口的预留。
    pub async fn apply_mapping_plan<'a>(
        &self,
        owner: &str,
        changes: &[(Option<&Mapping>, &'a Mapping)],
    ) -> Result<Vec<(&'a str, String)>> {
        let mut tx = self.begin_write().await?;
        let mut keys = Vec::new();
        for &(previous, desired) in changes {
            validate_mapping(desired)?;
            let action = if previous.is_none() {
                "batch_create"
            } else {
                "batch_update"
            };
            if desired.enabled {
                if previous.is_none()
                    && let Some(key) = self
                        .insert_unpublished_mapping(&mut tx, owner, desired)
                        .await?
                {
                    keys.push((desired.path.as_str(), key));
                }
                self.queue_mapping_change_in(&mut tx, owner, None, desired, action)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("映射配置正在应用"))?;
                continue;
            }
            match (previous.is_some(), desired.port.is_some()) {
                (false, false) => {
                    if let Some(key) = self.insert_mapping(&mut tx, owner, desired).await? {
                        keys.push((desired.path.as_str(), key));
                    }
                }
                (false, true) => self.insert_native_mapping(&mut tx, owner, desired).await?,
                (true, false) => self.replace_mapping(&mut tx, owner, desired).await?,
                (true, true) => self.replace_native_mapping(&mut tx, owner, desired).await?,
            }
            self.record_mapping_write(&mut tx, owner, desired, action)
                .await?;
        }
        tx.commit().await?;
        Ok(keys)
    }
}
