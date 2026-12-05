//! 渠道配置校验、租户隔离与乐观更新。

use super::*;

impl Database {
    /// 读取账号范围的通知渠道
    pub async fn notification_channels(&self, owner: &str) -> Result<Vec<NotificationChannel>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT * FROM notification_channels WHERE owner=? ORDER BY name,id LIMIT 32",
            )))
            .bind(owner)
            .fetch_all(pool)
            .await?
        }))
    }

    /// 按账号和渠道编号读取渠道定义
    pub async fn notification_channel(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<Option<NotificationChannel>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(
                self.sql("SELECT * FROM notification_channels WHERE owner=? AND id=?"),
            ))
            .bind(owner)
            .bind(id)
            .fetch_optional(pool)
            .await?
        }))
    }

    /// 持久化账号所属渠道及经过加密的凭据字段
    pub async fn create_notification_channel(&self, channel: &NotificationChannel) -> Result<()> {
        validate_channel(channel)?;
        let mut tx = self.lock_native_notifications().await?;
        let count: i64 = native_transaction!(tx, connection, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(
                self.sql("SELECT COUNT(*) FROM notification_channels WHERE owner=?"),
            ))
            .bind(&channel.owner)
            .fetch_one(connection)
            .await?
        });
        ensure!(count < MAX_CHANNELS, NotificationStoreError::Capacity);
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql("INSERT INTO notification_channels (id,owner,name,kind,sealed_config,enabled,revision,next_send_at,next_test_at) VALUES(?,?,?,?,?,?,1,0,0)")))
            .bind(&channel.id).bind(&channel.owner).bind(&channel.name).bind(&channel.kind)
            .bind(&channel.sealed_config).bind(channel.enabled).execute(connection).await.map_err(classify)?;
        });
        self.notification_audit(
            &mut tx,
            &channel.owner,
            "channel_create",
            &channel.id,
            tunnel_pki::now(),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// 按修订修改渠道配置，避免覆盖并发修改
    pub async fn update_notification_channel(&self, channel: &NotificationChannel) -> Result<bool> {
        validate_channel(channel)?;
        let mut tx = self.lock_native_notifications().await?;
        let changed = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE notification_channels SET name=?,kind=?,sealed_config=?,enabled=?,revision=revision+1 WHERE owner=? AND id=? AND revision=?")))
            .bind(&channel.name).bind(&channel.kind).bind(&channel.sealed_config).bind(channel.enabled)
            .bind(&channel.owner).bind(&channel.id).bind(channel.revision)
            .execute(connection).await.map_err(classify)?.rows_affected()
        }) == 1;
        if changed {
            self.notification_audit(
                &mut tx,
                &channel.owner,
                "channel_update",
                &channel.id,
                tunnel_pki::now(),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(changed)
    }

    /// 删除指定账号渠道，仍被规则依赖时按存储约束处理
    pub async fn delete_notification_channel(
        &self,
        owner: &str,
        id: &str,
        revision: i64,
    ) -> Result<bool> {
        let mut tx = self.lock_native_notifications().await?;
        let changed = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql("DELETE FROM notification_channels WHERE owner=? AND id=? AND revision=? AND NOT EXISTS (SELECT 1 FROM notification_rule_channels WHERE owner=? AND channel_id=?)")))
            .bind(owner).bind(id).bind(revision).bind(owner).bind(id)
            .execute(connection).await.map_err(classify)?.rows_affected()
        }) == 1;
        if changed {
            self.notification_audit(&mut tx, owner, "channel_delete", id, tunnel_pki::now())
                .await?;
        }
        tx.commit().await?;
        Ok(changed)
    }
}

fn validate_channel(row: &NotificationChannel) -> Result<()> {
    ensure!(
        Uuid::parse_str(&row.id).is_ok()
            && matches!(
                row.kind.as_str(),
                "dingtalk" | "wecom" | "feishu" | "webhook" | "email"
            )
            && valid_name(&row.name)
            && matches!(row.enabled, 0 | 1)
            && !row.sealed_config.is_empty()
            && row.sealed_config.len() <= 12_000,
        NotificationStoreError::Invalid
    );
    Ok(())
}
