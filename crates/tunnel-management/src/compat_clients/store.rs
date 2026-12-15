//! 以同一个数据库快照校验两个入口，以各自的修订号控制写入
mod availability;
pub(super) mod instance_mappings;
mod snapshot;
use snapshot::Settings;
pub use snapshot::reset_credentials;

use super::{FrpSettings, NeutrinoSettings, Protocol, frp::FrpUpdate, neutrino::NeutrinoUpdate};
use crate::{ApiError, role_permissions::admin_session};
use anyhow::{Context, Result};
use axum::http::{HeaderMap, StatusCode};
use serde_json::Value;
use std::{mem, sync::Arc};
use tokio::sync::{Mutex, Semaphore, watch};
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use tunnel_storage::DeviceKeyCipher;
use zeroize::Zeroizing;

mod frp_certificates;
pub(super) use frp_certificates::InvalidFrpClientCertificate;

const NAMESPACE: &str = DeviceKeyCipher::COMPAT_CLIENT_SETTINGS.0;
const KEY: &str = DeviceKeyCipher::COMPAT_CLIENT_SETTINGS.1;

type Validator = dyn Fn(&FrpSettings, &NeutrinoSettings) -> Result<Vec<u16>> + Send + Sync;

struct PreparedChange {
    sealed: Vec<u8>,
    view: Value,
    reserved_ports: Vec<u16>,
    enabled: bool,
    needs_reload: bool,
}

/// 数据库中的兼容设置及其进程内变更通知
#[derive(Clone)]
pub struct CompatClients(Arc<Inner>);

struct Inner {
    availability: tokio::sync::RwLock<Option<Arc<crate::client_registry::types::Availability>>>,
    state: Arc<State>,
    cipher: Arc<DeviceKeyCipher>,
    validate: Box<Validator>,
    control: std::net::SocketAddr,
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
    /// 使用部署密钥保护配置。调用方验证完整候选配置并返回待预留的兼容控制端口
    pub fn new(
        state: Arc<State>,
        cipher: Arc<DeviceKeyCipher>,
        control: std::net::SocketAddr,
        validate: impl Fn(&FrpSettings, &NeutrinoSettings) -> Result<Vec<u16>> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(Inner {
            availability: Default::default(),
            state,
            cipher,
            validate: Box::new(validate),
            control,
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

    /// 检查是否可预留兼容控制端口。并发管理请求须持有映射写锁
    pub async fn check_reserved_ports(&self, ports: &[u16]) -> Result<bool> {
        if ports.is_empty() {
            return Ok(true);
        }
        let occupied = self.0.state.db.port_occupation().await?;
        Ok(ports.iter().all(|port| !occupied.contains_key(port)))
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
        let status = self.0.runtime.borrow()[protocol.runtime_index()];
        view["shared_tcp"] = self.0.control.to_string().into();
        view["runtime_revision"] = status.revision.into();
        view["running"] = status.running.into();
        view["runtime_error"] = status.error.into();
        view
    }

    async fn read(&self) -> Result<(Option<Vec<u8>>, Settings)> {
        let raw = self.0.state.db.runtime_value(NAMESPACE, KEY).await?;
        let cipher = self.0.cipher.clone();
        tokio::task::spawn_blocking(move || {
            let settings = match &raw {
                Some(bytes) => Settings::open(&cipher, bytes)?,
                None => Settings::default(),
            };
            Ok((raw, settings))
        })
        .await
        .context("读取兼容客户端配置任务失败")?
    }

    pub(super) async fn update_frp(
        &self,
        update: FrpUpdate,
        headers: HeaderMap,
        native: Arc<NativeIngress>,
    ) -> Result<Value, ApiError> {
        self.commit(
            Protocol::Frp,
            update.revision,
            headers,
            "save_compat_client_settings",
            native,
            move |settings, revision| {
                settings.frp = update.apply(mem::take(&mut settings.frp), revision);
            },
        )
        .await
    }

    pub(super) async fn update_neutrino(
        &self,
        update: NeutrinoUpdate,
        headers: HeaderMap,
        native: Arc<NativeIngress>,
    ) -> Result<Value, ApiError> {
        self.commit(
            Protocol::Neutrino,
            update.revision,
            headers,
            "save_compat_client_settings",
            native,
            move |settings, revision| {
                settings.neutrino = update.apply(mem::take(&mut settings.neutrino), revision);
            },
        )
        .await
    }

    /// 替换证书与私钥时保留同一协议的其余设置，并原子发布修订
    pub(super) async fn replace_tls(
        &self,
        protocol: Protocol,
        expected_revision: u64,
        cert_pem: Zeroizing<String>,
        key_pem: Zeroizing<String>,
        headers: HeaderMap,
        native: Arc<NativeIngress>,
    ) -> Result<Value, ApiError> {
        self.commit(
            protocol,
            expected_revision,
            headers,
            "generate_compat_client_tls",
            native,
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
        headers: HeaderMap,
        action: &'static str,
        native: Arc<NativeIngress>,
        update: impl FnOnce(&mut Settings, u64) + Send + 'static,
    ) -> Result<Value, ApiError> {
        let pending = self.0.pending.clone().try_acquire_owned().map_err(|_| {
            ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "兼容客户端配置正在更新，请稍后重试",
            )
        })?;
        let store = self.clone();
        // 已受理的请求即使断开也完成写入、审计和运行时通知
        tokio::spawn(async move {
            let _pending = pending;
            let _writes = store.0.writes.lock().await;
            let (raw, settings) = store.read().await.map_err(unavailable)?;
            let revision = match protocol {
                Protocol::Frp => settings.frp.revision,
                Protocol::Neutrino => settings.neutrino.revision,
            };
            if revision != expected_revision {
                return Err(conflict());
            }
            let revision = revision.checked_add(1).ok_or_else(conflict)?;
            let prepare = store.clone();
            let PreparedChange {
                sealed,
                view,
                reserved_ports,
                enabled,
                needs_reload,
            } = tokio::task::spawn_blocking(move || {
                prepare.prepare(settings, protocol, revision, update)
            })
            .await
            .map_err(unavailable)??;
            let _mapping = store.0.state.mapping_gate.write().await;
            if !store
                .check_reserved_ports(&reserved_ports)
                .await
                .map_err(unavailable)?
                || reserved_ports.iter().copied().any(|port| {
                    native
                        .config()
                        .is_some_and(|config| config.allows_port(port))
                        && (native.compat_port_occupied(port, tunnel_protocol::Kind::Tcp)
                            || native.compat_port_occupied(port, tunnel_protocol::Kind::Udp))
                })
            {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "兼容客户端控制端口已分配给业务入口，请更换监听端口",
                ));
            }
            // 排队、准备证书期间可能改密或注销，提交时复核原会话。
            let actor = admin_session(&store.0.state, &headers).await?;
            let committed = store
                .0
                .state
                .db
                .compare_runtime_value(NAMESPACE, KEY, raw.as_deref(), Some(&sealed))
                .await
                .map_err(unavailable)?;
            if !committed {
                return Err(conflict());
            }
            store.invalidate_availability().await;
            native.protect_pending_ports(&reserved_ports);
            // 代次可能在收到通知后立即开始关闭，先将成功事件加入审计队列
            store.0.state.history.operation(
                &actor.username,
                protocol.resource(),
                action,
                "success",
            );
            // 版本落后或监听失败时仍须重新应用，不能只推进运行版本。
            let applied = !needs_reload
                && store.0.runtime.send_if_modified(|runtime| {
                    let status = &mut runtime[protocol.runtime_index()];
                    if status.revision != Some(expected_revision)
                        || status.error.is_some()
                        || status.running != enabled
                    {
                        return false;
                    }
                    status.revision = Some(revision);
                    true
                });
            if !applied {
                store
                    .0
                    .changes
                    .send_modify(|change| *change = change.wrapping_add(1));
            }
            Ok(store.with_runtime(protocol, view))
        })
        .await
        .map_err(unavailable)?
    }

    fn prepare(
        &self,
        mut settings: Settings,
        protocol: Protocol,
        revision: u64,
        update: impl FnOnce(&mut Settings, u64),
    ) -> Result<PreparedChange, ApiError> {
        // 在相同修订号下比较规范化配置，包含省略后沿用或显式替换的密钥。
        let (version, was_enabled) = match protocol {
            Protocol::Frp => (&mut settings.frp.revision, settings.frp.options.enabled),
            Protocol::Neutrino => (&mut settings.neutrino.revision, settings.neutrino.enabled),
        };
        *version = revision;
        let previous = Zeroizing::new(serde_json::to_vec(&settings).map_err(unavailable)?);
        update(&mut settings, revision);
        settings.frp.validate().map_err(invalid)?;
        settings.neutrino.validate().map_err(invalid)?;
        settings.frp.normalize_public_material().map_err(invalid)?;
        settings
            .neutrino
            .normalize_public_material()
            .map_err(invalid)?;
        let reserved_ports =
            (self.0.validate)(&settings.frp, &settings.neutrino).map_err(invalid)?;
        let (frp, neutrino) = (&settings.frp, &settings.neutrino);
        let (view, enabled) = match protocol {
            Protocol::Frp => (frp.view().map_err(unavailable)?, frp.enabled),
            Protocol::Neutrino => (neutrino.view(), neutrino.enabled),
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&settings).map_err(unavailable)?);
        Ok(PreparedChange {
            sealed: self.0.cipher.seal_compat_clients(&bytes).map_err(invalid)?,
            view,
            reserved_ports,
            enabled,
            // 入口始终停用时没有监听器或预留端口需要更换。
            needs_reload: (was_enabled || enabled) && previous != bytes,
        })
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
