//! 渠道模板按账号、渠道和场景隔离，修改与审计在同一事务提交。

use super::*;
use uuid::Uuid;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS notification_templates (
    owner VARCHAR(40) NOT NULL, channel_id VARCHAR(36) NOT NULL,
    channel_kind VARCHAR(12) NOT NULL, event_type VARCHAR(40) NOT NULL,
    phase VARCHAR(12) NOT NULL, title VARCHAR(192) NOT NULL, body TEXT NOT NULL,
    revision VARCHAR(36) NOT NULL,
    PRIMARY KEY(owner,channel_id,channel_kind,event_type,phase),
    FOREIGN KEY(owner,channel_id) REFERENCES notification_channels(owner,id) ON DELETE CASCADE
);
"#;

/// 账号所属的渠道模板及变量内容
#[derive(Clone)]
pub struct ChannelTemplate {
    pub event_type: String,
    pub phase: String,
    pub title: String,
    pub body: String,
    pub revision: String,
}

native_rows!(ChannelTemplate {
    event_type: text,
    phase: text,
    title: text,
    body: text,
    revision: text,
});

impl Database {
    /// 列出账号中已保存的通知模板
    pub async fn notification_templates(
        &self,
        channel: &NotificationChannel,
    ) -> Result<Vec<ChannelTemplate>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT event_type,phase,title,body,revision FROM notification_templates WHERE owner=? AND channel_id=? AND channel_kind=? ORDER BY event_type,phase LIMIT 64",
            )))
            .bind(&channel.owner).bind(&channel.id).bind(&channel.kind)
            .fetch_all(pool).await?
        }))
    }

    /// 按账号和渠道读取可用的模板
    pub async fn notification_template(
        &self,
        channel: &NotificationChannel,
        event_type: &str,
        phase: &str,
    ) -> Result<Option<ChannelTemplate>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT event_type,phase,title,body,revision FROM notification_templates WHERE owner=? AND channel_id=? AND channel_kind=? AND event_type=? AND phase=?",
            )))
            .bind(&channel.owner).bind(&channel.id).bind(&channel.kind)
            .bind(event_type).bind(phase).fetch_optional(pool).await?
        }))
    }

    /// 验证渠道归属后保存对应模板
    pub async fn save_notification_template(
        &self,
        channel: &NotificationChannel,
        event_type: &str,
        phase: &str,
        expected: Option<&str>,
        template: Option<(&str, &str)>,
    ) -> Result<Option<ChannelTemplate>> {
        let mut tx = self.lock_native_notifications().await?;
        let active_kind: Option<String> = native_transaction!(tx, connection, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(
                self.sql("SELECT kind FROM notification_channels WHERE owner=? AND id=?"),
            ))
            .bind(&channel.owner)
            .bind(&channel.id)
            .fetch_optional(connection)
            .await?
        });
        let active_kind = active_kind.ok_or(NotificationStoreError::NotFound)?;
        ensure!(
            active_kind == channel.kind,
            NotificationStoreError::Conflict
        );
        let current: Option<String> = native_transaction!(tx, connection, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(self.sql("SELECT revision FROM notification_templates WHERE owner=? AND channel_id=? AND channel_kind=? AND event_type=? AND phase=?")))
                .bind(&channel.owner).bind(&channel.id).bind(&channel.kind).bind(event_type).bind(phase)
                .fetch_optional(connection).await?
        });
        ensure!(
            current.as_deref() == expected,
            NotificationStoreError::Conflict
        );
        if current.is_some() {
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql("DELETE FROM notification_templates WHERE owner=? AND channel_id=? AND channel_kind=? AND event_type=? AND phase=?")))
                    .bind(&channel.owner).bind(&channel.id).bind(&channel.kind).bind(event_type).bind(phase)
                    .execute(connection).await?;
            });
        }
        let row = if let Some((title, body)) = template {
            let revision = Uuid::new_v4().to_string();
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql("INSERT INTO notification_templates(owner,channel_id,channel_kind,event_type,phase,title,body,revision) VALUES(?,?,?,?,?,?,?,?)")))
                    .bind(&channel.owner).bind(&channel.id).bind(&channel.kind).bind(event_type).bind(phase)
                    .bind(title).bind(body).bind(&revision).execute(connection).await?;
            });
            Some(ChannelTemplate {
                event_type: event_type.into(),
                phase: phase.into(),
                title: title.into(),
                body: body.into(),
                revision,
            })
        } else {
            None
        };
        self.notification_audit(
            &mut tx,
            &channel.owner,
            if row.is_some() {
                "template_save"
            } else {
                "template_reset"
            },
            &channel.id,
            tunnel_pki::now(),
        )
        .await?;
        tx.commit().await?;
        Ok(row)
    }
}
