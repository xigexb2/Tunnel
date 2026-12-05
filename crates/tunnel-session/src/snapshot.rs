//! 映射确认与发送命令时的主控制代次绑定。

use crate::State;
use std::time::Duration;
use tokio::{sync::oneshot, time::timeout};
use tunnel_protocol::snapshot::{Ack, Command, Stage};
use uuid::Uuid;

/// 交给当前设备控制任务的配置命令和一次性确认通道
pub struct SnapshotExchange {
    pub command: Command,
    pub reply: oneshot::Sender<Ack>,
}

/// 区分设备离线、能力拒绝、会话替换与命令执行结果未确认
#[derive(Debug)]
pub enum SnapshotError {
    Offline,
    Unsupported(Uuid),
    Replaced,
    Unconfirmed,
    Rejected(Uuid),
}

impl State {
    /// 通知当前控制任务重新检查待发布映射，设备离线时由后续上线流程扫描
    pub async fn wake_mapping_provider(&self, provider: &str) {
        if let Some(updates) = self
            .controls
            .lock()
            .await
            .get(provider)
            .and_then(|control| control.mapping_updates.as_ref())
        {
            updates.notify_one();
        }
    }

    /// 返回支持配置快照的当前控制代次
    pub async fn snapshot_generation(&self, provider: &str) -> Result<Uuid, SnapshotError> {
        let controls = self.controls.lock().await;
        let control = controls.get(provider).ok_or(SnapshotError::Offline)?;
        if !control.managed || control.snapshots.is_none() {
            return Err(SnapshotError::Unsupported(control.generation));
        }
        Ok(control.generation)
    }

    /// 在写入确认结果前核对提供端控制代次仍然有效
    pub async fn verify_snapshot_generation(&self, provider: &str, generation: Uuid) -> bool {
        self.controls
            .lock()
            .await
            .get(provider)
            .is_some_and(|control| control.generation == generation)
    }

    /// 发送命令并等候当前代次确认，队列等待与回执共用五秒期限
    ///
    /// 指定代次时必须在发送和收到确认后都匹配。超时返回未确认，设备侧结果可能已生效
    pub async fn exchange_snapshot(
        &self,
        provider: &str,
        generation: Option<Uuid>,
        command: Command,
    ) -> Result<Uuid, SnapshotError> {
        let (current, sender) = {
            let controls = self.controls.lock().await;
            let control = controls.get(provider).ok_or(SnapshotError::Offline)?;
            if generation.is_some_and(|expected| expected != control.generation) {
                return Err(SnapshotError::Replaced);
            }
            (
                control.generation,
                control
                    .snapshots
                    .clone()
                    .ok_or(SnapshotError::Unsupported(control.generation))?,
            )
        };
        let version = command.version();
        let expected = command.expected_stage();
        let (reply, incoming) = oneshot::channel();
        let ack = timeout(Duration::from_secs(5), async {
            sender
                .send(SnapshotExchange { command, reply })
                .await
                .ok()?;
            incoming.await.ok()
        })
        .await
        .ok()
        .flatten()
        .ok_or(SnapshotError::Unconfirmed)?;
        if !self.verify_snapshot_generation(provider, current).await {
            return Err(SnapshotError::Replaced);
        }
        if ack.version != version {
            return Err(SnapshotError::Unconfirmed);
        }
        match ack.stage {
            Stage::Rejected => Err(SnapshotError::Rejected(current)),
            stage if stage == expected => Ok(current),
            _ => Err(SnapshotError::Unconfirmed),
        }
    }
}
