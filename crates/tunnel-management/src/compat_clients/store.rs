//! 以同一个数据库快照校验两个入口，以各自的修订号控制写入

use super::{FrpSettings, NeutrinoSettings, Protocol, frp::FrpUpdate, neutrino::NeutrinoUpdate};
use crate::ApiError;
use anyhow::{Context, Result};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{mem, sync::Arc};
use tokio::sync::{Mutex, Semaphore, watch};
use tunnel_storage::{Database, DeviceKeyCipher};
use zeroize::Zeroizing;

const NAMESPACE: &str = "compat_clients";
const KEY: &str = "settings";

type Validator = dyn Fn(&FrpSettings, &NeutrinoSettings) -> Result<()> + Send + Sync;

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    frp: FrpSettings,
    neutrino: NeutrinoSettings,
}

/// 数据库中的兼容设置及其进程内变更通知
#[derive(Clone)]
pub struct CompatClients(Arc<Inner>);

struct Inner {
    db: Arc<Database>,
    cipher: Arc<DeviceKeyCipher>,
    validate: Box<Validator>,
    writes: Mutex<()>,
    pending: Arc<Semaphore>,
    changes: watch::Sender<u64>,
    runtime: watch::Sender<[RuntimeStatus; 2]>,
}

#[derive(Clone, Copy, Default)]
struct RuntimeStatus {
    revision: Option<u64>,
    running: bool,
    error: Option<&'static str>,
}

impl CompatClients {
    /// 使用部署密钥保护配置，并让调用方验证完整候选配置
    pub fn new(
        db: Arc<Database>,
        cipher: Arc<DeviceKeyCipher>,
        validate: impl Fn(&FrpSettings, &NeutrinoSettings) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(Inner {
            db,
            cipher,
            validate: Box::new(validate),
            writes: Mutex::new(()),
            pending: Arc::new(Semaphore::new(8)),
            changes: watch::channel(0).0,
            runtime: watch::channel([RuntimeStatus::default(); 2]).0,
        }))
    }

    /// 读取同一数据库快照中的两组设置。空库返回禁用状态
    pub async fn load(&self) -> Result<(FrpSettings, NeutrinoSettings)> {
        let (_, settings) = self.read().await?;
        Ok((settings.frp, settings.neutrino))
    }

    /// 订阅持久化后的变更，通知值用于识别新事件
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.0.changes.subscribe()
    }

    /// 记录本代监听器的应用结果，错误信息须适合传给管理台
    pub fn set_runtime(
        &self,
        frp_revision: u64,
        frp_running: bool,
        frp_error: Option<&'static str>,
        neutrino_revision: u64,
        neutrino_running: bool,
        neutrino_error: Option<&'static str>,
    ) {
        self.0.runtime.send_replace([
            RuntimeStatus {
                revision: Some(frp_revision),
                running: frp_running,
                error: frp_error,
            },
            RuntimeStatus {
                revision: Some(neutrino_revision),
                running: neutrino_running,
                error: neutrino_error,
            },
        ]);
    }

    pub(super) fn with_runtime(&self, protocol: Protocol, mut view: Value) -> Value {
        let runtime = self.0.runtime.borrow();
        let status = match protocol {
            Protocol::Frp => runtime[0],
            Protocol::Neutrino => runtime[1],
        };
        view["runtime_revision"] = status.revision.into();
        view["running"] = status.running.into();
        view["runtime_error"] = status.error.into();
        view
    }

    async fn read(&self) -> Result<(Option<Vec<u8>>, Settings)> {
        let raw = self.0.db.runtime_value(NAMESPACE, KEY).await?;
        let cipher = self.0.cipher.clone();
        tokio::task::spawn_blocking(move || {
            let settings = match &raw {
                Some(bytes) => {
                    let clear = cipher.open_compat_clients(bytes)?;
                    serde_json::from_slice(&clear).context("解析兼容客户端配置失败")?
                }
                None => Settings::default(),
            };
            Ok((raw, settings))
        })
        .await
        .context("读取兼容客户端配置任务失败")?
    }

    pub(super) async fn update_frp(&self, update: FrpUpdate) -> Result<Value, ApiError> {
        self.commit(Protocol::Frp, update.revision, move |settings, revision| {
            settings.frp = update.apply(mem::take(&mut settings.frp), revision);
        })
        .await
        .map(|(_, view)| view)
    }

    pub(super) async fn update_neutrino(&self, update: NeutrinoUpdate) -> Result<Value, ApiError> {
        self.commit(
            Protocol::Neutrino,
            update.revision,
            move |settings, revision| {
                settings.neutrino = update.apply(mem::take(&mut settings.neutrino), revision);
            },
        )
        .await
        .map(|(_, view)| view)
    }

    /// 替换证书与私钥时保留同一协议的其余设置，并原子发布修订
    pub(super) async fn replace_tls(
        &self,
        protocol: Protocol,
        expected_revision: u64,
        cert_pem: Zeroizing<String>,
        key_pem: Zeroizing<String>,
    ) -> Result<(u64, Value), ApiError> {
        self.commit(
            protocol,
            expected_revision,
            move |settings, revision| match protocol {
                Protocol::Frp => {
                    settings.frp.revision = revision;
                    settings.frp.tls_cert_pem = Some(cert_pem);
                    settings.frp.tls_key_pem = Some(key_pem);
                }
                Protocol::Neutrino => {
                    settings.neutrino.revision = revision;
                    settings.neutrino.tls_cert_pem = Some(cert_pem);
                    settings.neutrino.tls_key_pem = Some(key_pem);
                }
            },
        )
        .await
    }

    async fn commit(
        &self,
        protocol: Protocol,
        expected_revision: u64,
        update: impl FnOnce(&mut Settings, u64) + Send + 'static,
    ) -> Result<(u64, Value), ApiError> {
        let pending = self.0.pending.clone().try_acquire_owned().map_err(|_| {
            ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "兼容客户端配置正在更新，请稍后重试",
            )
        })?;
        let store = self.clone();
        // 已受理的请求即使断开也完成写入和运行时通知
        tokio::spawn(async move {
            let _pending = pending;
            let _writes = store.0.writes.lock().await;
            let (raw, mut settings) = store.read().await.map_err(unavailable)?;
            let revision = match protocol {
                Protocol::Frp => settings.frp.revision,
                Protocol::Neutrino => settings.neutrino.revision,
            };
            if revision != expected_revision {
                return Err(conflict());
            }
            let revision = revision.checked_add(1).ok_or_else(conflict)?;
            update(&mut settings, revision);
            let prepare = store.clone();
            let (sealed, view) =
                tokio::task::spawn_blocking(move || prepare.prepare(settings, protocol))
                    .await
                    .map_err(unavailable)??;
            let committed = store
                .0
                .db
                .compare_runtime_value(NAMESPACE, KEY, raw.as_deref(), Some(&sealed))
                .await
                .map_err(unavailable)?;
            if !committed {
                return Err(conflict());
            }
            store
                .0
                .changes
                .send_modify(|change| *change = change.wrapping_add(1));
            Ok((revision, store.with_runtime(protocol, view)))
        })
        .await
        .map_err(unavailable)?
    }

    fn prepare(
        &self,
        mut settings: Settings,
        protocol: Protocol,
    ) -> Result<(Vec<u8>, Value), ApiError> {
        settings.frp.validate().map_err(invalid)?;
        settings.neutrino.validate().map_err(invalid)?;
        settings.frp.normalize_public_material().map_err(invalid)?;
        settings
            .neutrino
            .normalize_public_material()
            .map_err(invalid)?;
        (self.0.validate)(&settings.frp, &settings.neutrino).map_err(invalid)?;
        let view = match protocol {
            Protocol::Frp => settings.frp.view().map_err(unavailable)?,
            Protocol::Neutrino => settings.neutrino.view(),
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&settings).map_err(unavailable)?);
        let sealed = self.0.cipher.seal_compat_clients(&bytes).map_err(invalid)?;
        Ok((sealed, view))
    }
}

fn conflict() -> ApiError {
    ApiError(StatusCode::CONFLICT, "兼容客户端配置已更新，请刷新后重试")
}

fn invalid(_: impl std::fmt::Display) -> ApiError {
    ApiError(
        StatusCode::BAD_REQUEST,
        "兼容客户端配置校验失败，请检查监听、认证和 TLS 配置",
    )
}

pub(super) fn unavailable(_: impl std::fmt::Display) -> ApiError {
    tracing::warn!("兼容客户端配置读写失败");
    ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "暂时无法读写兼容客户端配置",
    )
}
