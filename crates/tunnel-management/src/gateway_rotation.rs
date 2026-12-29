//! 使用数据库协调网关叶证书轮换，并将已提交身份发布给运行时

mod api;
mod authorization;
mod material;
mod operations;
pub use material::{ManagedMaterialPublisher, ManagedReplacement, MaterialRotation};
mod identity_store;
pub(super) use api::router;

use anyhow::Result;
use identity_store::Candidate;
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{Notify, RwLock, watch},
    time::{Instant, MissedTickBehavior},
};
use tunnel_gateway::Tls;
use tunnel_pki::{self as pki, Identity, Issuer, ServerCertificate};
use tunnel_storage::{
    Database,
    gateway_rotation::{GatewayRotationOperation, GatewayRotationPolicy},
};

const KEEP_SECONDS: i64 = 90 * 24 * 60 * 60;
const REQUEST_TTL_SECONDS: i64 = 15 * 60;

struct Published {
    identity: Arc<Identity>,
    certificate: ServerCertificate,
}

/// 持有当前运行时的 TLS 快照，数据库按服务名协调叶证书发布
pub struct GatewayRotation {
    host: String,
    root: String,
    issuer: Arc<Issuer>,
    active: RwLock<Published>,
    tls: watch::Sender<Tls>,
    wake: Notify,
}

impl GatewayRotation {
    /// 导出当前网关代次使用的公开部署根证书。
    pub(crate) fn deployment_root(&self) -> &str {
        &self.root
    }

    pub async fn load(
        db: &Database,
        host: String,
        root: String,
        issuer: Arc<Issuer>,
    ) -> Result<Arc<Self>> {
        let Candidate { published, tls } = identity_store::load(db, &host, &root, &issuer).await?;
        let (tls, _) = watch::channel(tls);
        Ok(Arc::new(Self {
            host,
            root,
            issuer,
            active: RwLock::new(published),
            tls,
            wake: Notify::new(),
        }))
    }

    pub fn subscribe(&self) -> watch::Receiver<Tls> {
        self.tls.subscribe()
    }

    pub async fn run(self: Arc<Self>, db: &Database) {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut trim_after = Instant::now();
        let mut health_generation = String::new();
        loop {
            tokio::select! {
                _ = interval.tick() => {},
                _ = self.wake.notified() => {},
            }
            if let Err(error) = self.step(db).await {
                tracing::warn!(%error, "网关轮换协调失败，将重试");
            }
            let active = self.active.read().await.certificate.clone();
            if active.generation != health_generation {
                match db.publish_gateway_leaf_health(active.expires_at).await {
                    Ok(()) => health_generation = active.generation,
                    Err(error) => tracing::warn!(%error, "网关证书健康状态更新失败，将重试"),
                }
            }
            if Instant::now() >= trim_after {
                trim_after = Instant::now() + Duration::from_secs(3600);
                if let Err(error) = db.trim_gateway_rotations(pki::now() - KEEP_SECONDS).await {
                    tracing::warn!(%error, "网关轮换记录清理失败");
                }
            }
        }
    }

    async fn step(self: &Arc<Self>, db: &Database) -> Result<()> {
        if let Some(op) = db.active_gateway_rotation().await? {
            if op.status == "activating" {
                self.refresh_identity(db).await?;
            }
            return self.process(db, op).await;
        }
        let policy = db.gateway_rotation_policy().await?;
        let active = self.active.read().await;
        let now = pki::now();
        if next_at(&policy, &active.certificate).is_some_and(|due| due <= now) {
            // 每分钟最多重试一次定时签发，减轻 CA 故障时的请求压力
            let key = format!("{}:{}", active.certificate.generation, now.div_euclid(60));
            let expected = &active.certificate.generation;
            db.queue_gateway_rotation(
                expected,
                expected,
                "rekey",
                ("@scheduler", &key),
                Some(policy.version),
            )
            .await?;
        }
        Ok(())
    }

    async fn process(self: &Arc<Self>, db: &Database, op: GatewayRotationOperation) -> Result<()> {
        let (identity, generation) = {
            let active = self.active.read().await;
            (
                active.identity.clone(),
                active.certificate.generation.clone(),
            )
        };
        if op.status == "activating" && op.generation.as_deref() == Some(&generation) {
            db.advance_gateway_rotation(&op.id, "activating", "succeeded", None, None)
                .await?;
            return Ok(());
        }
        if generation != op.expected_generation {
            db.advance_gateway_rotation(
                &op.id,
                &op.status,
                "needs_attention",
                None,
                Some("generation_changed"),
            )
            .await?;
            return Ok(());
        }
        if op.status != "activating"
            && pki::now().saturating_sub(op.requested_at) >= REQUEST_TTL_SECONDS
        {
            db.advance_gateway_rotation(
                &op.id,
                &op.status,
                "failed",
                None,
                Some("request_expired"),
            )
            .await?;
            return Ok(());
        }
        // 重启或提交结果未知时，先核对数据库选择的身份再确认完成。
        if op.status == "activating" {
            db.advance_gateway_rotation(
                &op.id,
                "activating",
                "failed",
                None,
                Some("activation_interrupted"),
            )
            .await?;
            return Ok(());
        }
        if op.status != "queued" {
            db.advance_gateway_rotation(&op.id, &op.status, "queued", None, None)
                .await?;
            return Ok(());
        }
        if !db
            .advance_gateway_rotation(&op.id, "queued", "preparing", None, None)
            .await?
        {
            return Ok(());
        }
        let context = self.clone();
        tracing::info!(target: "tunnel_console::management", runtime_event = "console.step", stage = op.trigger_kind.as_str(), "开始轮换网关叶证书");
        let renew = op.action == "renew";
        let previous_expiry = identity.expires_at;
        let signed = tokio::task::spawn_blocking(move || {
            context
                .issuer
                .server_with_key(&context.host, renew.then_some(identity.key.as_str()))
        })
        .await?;
        let identity = match signed {
            Ok(identity) => identity,
            Err(error) => {
                return finish_failure(db, &op.id, "preparing", "signing_failed", error).await;
            }
        };
        if op.trigger_kind == "automatic" && identity.expires_at <= previous_expiry {
            return finish_failure(
                db,
                &op.id,
                "preparing",
                "validity_not_extended",
                anyhow::anyhow!("中间 CA 剩余期限无法延长叶证书有效期"),
            )
            .await;
        }
        if !db
            .advance_gateway_rotation(&op.id, "preparing", "verifying", None, None)
            .await?
        {
            return Ok(());
        }
        let context = self.clone();
        let verified = tokio::task::spawn_blocking(move || {
            Candidate::new(&context.root, &context.host, identity, false)
        })
        .await?;
        let candidate = match verified {
            Ok(candidate) => candidate,
            Err(error) => {
                return finish_failure(db, &op.id, "verifying", "verification_failed", error).await;
            }
        };
        self.activate(db, &op.id, candidate).await
    }

    async fn activate(
        self: &Arc<Self>,
        db: &Database,
        id: &str,
        candidate: Candidate,
    ) -> Result<()> {
        let generation = &candidate.published.certificate.generation;
        if !db
            .advance_gateway_rotation(id, "verifying", "activating", Some(generation), None)
            .await?
        {
            return Ok(());
        }
        let previous = self.active.read().await.identity.clone();
        if !identity_store::compare_install(
            db,
            &self.host,
            &previous,
            &candidate.published.identity,
        )
        .await?
        {
            db.advance_gateway_rotation(
                id,
                "activating",
                "needs_attention",
                None,
                Some("generation_changed"),
            )
            .await?;
            return Ok(());
        }
        self.publish_identity(candidate).await;
        tracing::info!(target: "tunnel_console::management", runtime_event = "console.step", "网关叶证书已切换，新连接将使用新证书");
        db.advance_gateway_rotation(id, "activating", "succeeded", None, None)
            .await?;
        Ok(())
    }

    async fn refresh_identity(&self, db: &Database) -> Result<()> {
        let active = self.active.read().await.identity.clone();
        if let Some(candidate) =
            identity_store::refresh(db, &self.host, &self.root, &self.issuer, &active).await?
        {
            self.publish_identity(candidate).await;
        }
        Ok(())
    }

    async fn publish_identity(&self, Candidate { published, tls }: Candidate) {
        // 发布与 API 代次查询共享同步边界，已有连接继续持有自己的 TLS 快照
        let mut active = self.active.write().await;
        self.tls.send_replace(tls);
        *active = published;
    }
}

fn next_at(policy: &GatewayRotationPolicy, certificate: &ServerCertificate) -> Option<i64> {
    (policy.enabled != 0).then(|| {
        // 签发器将证书起点回拨 120 秒，容许参与端的轻微时钟偏差
        (certificate.not_before + 120 + policy.interval_secs).min(certificate.expires_at - 3600)
    })
}

async fn finish_failure(
    db: &Database,
    id: &str,
    phase: &str,
    code: &str,
    error: anyhow::Error,
) -> Result<()> {
    tracing::warn!(target: "tunnel_console::management", runtime_event = "console.step", stage = phase, code, "网关叶证书轮换失败");
    tracing::warn!(operation_id = id, %error, "网关叶证书轮换失败");
    db.advance_gateway_rotation(id, phase, "failed", None, Some(code))
        .await?;
    Ok(())
}
