//! 中间 CA、通知包装密钥和通信口令共用持久化操作记录

pub(super) mod api;
mod managed;
mod transport_token;
mod trust;
pub(super) use api::router;
pub use managed::{ManagedMaterialPublisher, ManagedReplacement};

use anyhow::Result;
use std::{env, path::PathBuf, sync::Arc, time::Duration};
use tokio::time::{MissedTickBehavior, interval};
use trust::TrustRotation;
use tunnel_gateway::TransportTokenStatus;
use tunnel_pki::{RootCaFiles, TrustMaterial};
use tunnel_storage::{
    Database,
    material_rotation::{Operation, Progress, Request},
    notifications::{NotificationCipher, RewrapValidation},
};

const TRUST: &str = "pki_trust";
const WRAPPING: &str = "wrapping_key";
const TRANSPORT_TOKEN: &str = "transport_token";
const REWRAP_BATCH: i64 = 64;

pub struct MaterialRotation {
    trust: Option<TrustRotation>,
    cipher: Option<Arc<NotificationCipher>>,
    auto_rewrap: bool,
    managed: Option<Arc<dyn ManagedMaterialPublisher>>,
    successor_keyring: Option<PathBuf>,
    transport_token: TransportTokenStatus,
}

impl MaterialRotation {
    /// 部署凭据从现有受控来源读取，管理台只处理变更意图和代次
    pub fn load(
        trust_input: Option<Arc<TrustMaterial>>,
        host: String,
        cipher: Option<Arc<NotificationCipher>>,
        managed: Option<Arc<dyn ManagedMaterialPublisher>>,
        transport_token: TransportTokenStatus,
        rotation_root: Option<RootCaFiles>,
    ) -> Result<Arc<Self>> {
        let trust = trust_input
            .map(|material| TrustRotation::load(material, host, rotation_root, managed.is_some()))
            .transpose()?;
        Ok(Arc::new(Self {
            trust,
            cipher,
            auto_rewrap: env::var("TUNNEL_NOTIFICATION_AUTO_REWRAP")
                .is_ok_and(|value| value == "true"),
            successor_keyring: managed
                .as_ref()
                .and_then(|_| env::var_os("TUNNEL_NOTIFICATION_SUCCESSOR_KEYRING_FILE"))
                .map(PathBuf::from),
            managed,
            transport_token,
        }))
    }

    /// 返回数据库已选中且需要重新打开运行时的同根 CA 材料代次。
    pub async fn run(&self, db: &Database) -> String {
        let mut timer = interval(Duration::from_secs(2));
        timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            timer.tick().await;
            if let Err(error) = self.advance_wrapping(db).await {
                tracing::warn!(%error, "包装密钥轮换暂时无法推进");
            }
            if let Some(trust) = &self.trust {
                match trust.advance(db, self.managed.as_ref()).await {
                    Ok(Some(generation)) => {
                        tracing::info!(target: "tunnel_console::management", runtime_event = "console.step", "网关信任材料已更新，准备重新加载");
                        return generation;
                    }
                    Ok(None) => {}
                    Err(error) => tracing::warn!(%error, "CA 轮换暂时无法推进"),
                }
            }
            if let Err(error) = self.advance_transport_token(db).await {
                tracing::warn!(%error, "通信口令轮换暂时无法推进");
            }
        }
    }

    fn versioned_cipher(&self) -> Option<(&NotificationCipher, usize)> {
        let cipher = self.cipher.as_deref()?;
        Some((cipher, cipher.key_count()))
    }

    /// 用进程已加载的材料确认资源代次。
    pub(super) fn active_generation(&self, resource: &str) -> Option<String> {
        match resource {
            TRUST => self.trust.as_ref().map(|trust| trust.generation.clone()),
            WRAPPING => self
                .versioned_cipher()
                .map(|(cipher, _)| cipher.active_id().to_owned()),
            TRANSPORT_TOKEN => Some(self.transport_token_status().generation),
            _ => None,
        }
    }

    async fn advance_wrapping(&self, db: &Database) -> Result<()> {
        let Some(operation) = db.current_material_rotation(WRAPPING).await? else {
            if self.auto_rewrap
                && let Some((cipher, count)) = self.versioned_cipher()
                && count > 1
            {
                let generation = cipher.active_id();
                db.queue_material_rotation(
                    Request {
                        resource: WRAPPING,
                        action: "rewrap",
                        actor: "system",
                        request_key: generation,
                        source: "automatic",
                        expected_generation: generation,
                    },
                    generation,
                )
                .await?;
            }
            return Ok(());
        };
        if matches!(operation.action.as_str(), "publish" | "generate") {
            return self.advance_managed_keyring(db, &operation).await;
        }
        let Some((cipher, _)) = self
            .versioned_cipher()
            .filter(|(cipher, _)| cipher.active_id() == operation.expected_generation)
        else {
            db.record_material_progress(
                &operation,
                Progress::state("failed", Some("key_generation_changed")),
            )
            .await?;
            return Ok(());
        };
        self.process_batch(db, &operation, cipher).await
    }

    async fn process_batch(
        &self,
        db: &Database,
        operation: &Operation,
        cipher: &NotificationCipher,
    ) -> Result<()> {
        let verify = operation.action == "verify" || operation.status == "verifying";
        let batch = db
            .rewrap_notification_keys(cipher, operation.cursor_id.as_deref(), REWRAP_BATCH, verify)
            .await;
        let batch = match batch {
            Ok(batch) => batch,
            Err(error) if error.is::<RewrapValidation>() => {
                db.record_material_progress(
                    operation,
                    Progress::state("failed", Some("channel_ciphertext_validation_failed")),
                )
                .await?;
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let (status, cursor, code) = if batch.conflicts != 0 {
            // 批内有改动竞争时重新扫描，游标不可越过可能仍持有历史密钥的行
            ("preparing", None, None)
        } else if let Some(cursor) = batch.next_after_id.as_deref() {
            (
                if verify { "verifying" } else { "preparing" },
                Some(cursor),
                None,
            )
        } else if verify {
            ("succeeded", None, Some("active_key_verified"))
        } else {
            ("verifying", None, None)
        };
        let saved = db
            .record_material_progress(
                operation,
                Progress {
                    status,
                    target: Some(cipher.active_id()),
                    cursor,
                    scanned: batch.scanned as i64,
                    changed: batch.updated as i64,
                    code,
                },
            )
            .await?;
        if saved {
            tracing::info!(target: "tunnel_console::management", runtime_event = "console.step", stage = status, count = batch.scanned, "通知密钥轮换批次已处理");
        }
        Ok(())
    }
}
