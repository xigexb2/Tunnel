//! 在设备归属和角色授权内修改中微子映射，仅刷新该实例的监听。
//!
//! author: xigexb
//! data: 2026-12-12T13:43:22+08:00
//! since: 0.0.2

use super::{CompatClients, KEY, NAMESPACE, Protocol, Settings, conflict, unavailable};
use crate::{
    Api, ApiError, RolePermissions, auth,
    compat_clients::{NeutrinoMapping, NeutrinoSettings},
    role_permissions::recheck_config_write,
    write_guard,
};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, State as AppState},
    http::{HeaderMap, Method, StatusCode},
    routing::{get, put},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::{NativeIngress, neutrino::NeutrinoMappings};
use tunnel_session::State;
use tunnel_storage::ClientType;
use uuid::Uuid;
use zeroize::Zeroizing;

const PATH: &str = "/api/v1/clients/{id}/neutrino-mappings";
const LEGACY_PATH: &str = "/api/v1/clients/{id}/neutrino-legacy/remove";

pub(in crate::compat_clients) fn router() -> Router<Arc<State>> {
    Router::new()
        .route(PATH, get(read).put(save))
        .route(LEGACY_PATH, put(remove_legacy))
        .layer(DefaultBodyLimit::max(512 * 1024))
}

/// 旧设备可能同时有原生身份与中微子映射，返回本设备的原关联。
async fn check_owner(
    state: &State,
    owner: &str,
    device: &str,
    settings: &NeutrinoSettings,
) -> Result<(), ApiError> {
    let legacy = settings
        .credentials
        .iter()
        .flatten()
        .any(|row| row.provider_id == device)
        || settings
            .mappings
            .iter()
            .any(|row| row.provider_id == device);
    if state
        .db
        .owns_client(owner, device)
        .await
        .map_err(unavailable)?
        && (legacy
            || state.db.client_type(device).await.map_err(unavailable)?
                == Some(ClientType::Neutrino))
    {
        return Ok(());
    }
    Err(ApiError(
        StatusCode::NOT_FOUND,
        "找不到当前账号的中微子客户端",
    ))
}

fn view(settings: &NeutrinoSettings, device: &str) -> Value {
    let mappings: Vec<_> = settings
        .mappings
        .iter()
        .filter(|row| row.provider_id == device)
        .collect();
    let legacy_count = settings
        .credentials
        .iter()
        .flatten()
        .filter(|row| row.provider_id == device)
        .count();
    json!({"revision":settings.revision, "mappings":mappings, "legacy_count":legacy_count})
}

async fn read(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<CompatClients>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Api {
    let owner = auth(&state, &headers, Permission::Read).await?;
    let device = id.to_string();
    let (_, settings) = store.load().await.map_err(unavailable)?;
    check_owner(&state, &owner.username, &device, &settings).await?;
    Ok(Json(view(&settings, &device)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MappingInput {
    revision: u64,
    mappings: Vec<NeutrinoMapping>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    revision: u64,
}

enum Update {
    Mappings(Vec<NeutrinoMapping>),
    RemoveLegacy,
}

struct Editor {
    store: CompatClients,
    native: Arc<NativeIngress>,
    permissions: RolePermissions,
    headers: HeaderMap,
    device: String,
}

async fn save(
    Extension(store): Extension<CompatClients>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<MappingInput>,
) -> Api {
    if input.mappings.len() > 512 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "中微子映射超过数量上限"));
    }
    Editor {
        store,
        native,
        permissions,
        headers,
        device: id.to_string(),
    }
    .commit(input.revision, Update::Mappings(input.mappings))
    .await
}

async fn remove_legacy(
    Extension(store): Extension<CompatClients>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<Revision>,
) -> Api {
    Editor {
        store,
        native,
        permissions,
        headers,
        device: id.to_string(),
    }
    .commit(input.revision, Update::RemoveLegacy)
    .await
}

impl Editor {
    async fn commit(self, expected: u64, update: Update) -> Api {
        write_guard(&self.headers)?;
        let owner = auth(&self.store.0.state, &self.headers, Permission::Configure)
            .await?
            .username;
        let permit = self
            .store
            .0
            .pending
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "设置正在更新，请稍后重试"))?;
        tokio::spawn(async move {
            let _permit = permit;
            let state = &self.store.0.state;
            let _writes = self.store.0.writes.lock().await;
            let _gate = state.mapping_gate.write().await;
            let (raw, mut settings) = self.store.read().await.map_err(unavailable)?;
            check_owner(state, &owner, &self.device, &settings.neutrino).await?;
            if settings.neutrino.revision != expected {
                return Err(conflict());
            }
            let path = if matches!(update, Update::RemoveLegacy) {
                LEGACY_PATH
            } else {
                PATH
            };
            self.recheck(&owner, path, Method::PUT).await?;
            let live = match update {
                Update::Mappings(rows) => Some(
                    self.apply_mappings(&owner, &mut settings.neutrino, rows)
                        .await?,
                ),
                Update::RemoveLegacy => {
                    if !settings
                        .neutrino
                        .credentials
                        .iter()
                        .flatten()
                        .any(|row| row.provider_id == self.device)
                    {
                        return Ok(Json(view(&settings.neutrino, &self.device)));
                    }
                    if let Some(rows) = &mut settings.neutrino.credentials {
                        rows.retain(|row| row.provider_id != self.device);
                        if rows.is_empty() {
                            settings.neutrino.credentials = None;
                        }
                    }
                    None
                }
            };
            let revision = expected.checked_add(1).ok_or_else(conflict)?;
            settings.neutrino.revision = revision;
            let result = view(&settings.neutrino, &self.device);
            self.persist(settings, raw.as_deref()).await?;
            self.store.invalidate_availability().await;
            let action = if let Some(mappings) = live {
                self.native
                    .neutrino_mappings
                    .send_replace(Some(Arc::new(mappings)));
                "save_neutrino_instance_mappings"
            } else {
                self.native.neutrino_legacy_removals.send_modify(|set| {
                    set.insert(self.device.clone());
                });
                "remove_neutrino_legacy_credential"
            };
            self.store.0.runtime.send_modify(|runtime| {
                let status = &mut runtime[Protocol::Neutrino.runtime_index()];
                if status.revision == Some(expected) {
                    status.revision = Some(revision);
                }
            });
            state
                .history
                .operation(&owner, &self.device, action, "success");
            Ok(Json(result))
        })
        .await
        .map_err(unavailable)?
    }

    async fn recheck(&self, owner: &str, path: &str, method: Method) -> Result<(), ApiError> {
        recheck_config_write(
            &self.permissions,
            &self.store.0.state,
            &self.headers,
            owner,
            path,
            &method,
        )
        .await
    }

    async fn persist(&self, settings: Settings, raw: Option<&[u8]>) -> Result<(), ApiError> {
        let cipher = self.store.0.cipher.clone();
        let sealed = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
            let clear = Zeroizing::new(serde_json::to_vec(&settings)?);
            cipher.seal_compat_clients(&clear)
        })
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?;
        if !self
            .store
            .0
            .state
            .db
            .compare_runtime_value(NAMESPACE, KEY, raw, Some(&sealed))
            .await
            .map_err(unavailable)?
        {
            return Err(conflict());
        }
        Ok(())
    }

    async fn apply_mappings(
        &self,
        owner: &str,
        settings: &mut NeutrinoSettings,
        mut rows: Vec<NeutrinoMapping>,
    ) -> Result<NeutrinoMappings, ApiError> {
        let old: Vec<_> = settings
            .mappings
            .iter()
            .filter(|row| row.provider_id == self.device)
            .collect();
        let same = |a: &NeutrinoMapping, b: &NeutrinoMapping| {
            a.protocol == b.protocol && a.listen_port == b.listen_port
        };
        let mut create = false;
        let mut edit = false;
        for row in &mut rows {
            if !row.provider_id.is_empty() && row.provider_id != self.device {
                return Err(ApiError(StatusCode::BAD_REQUEST, "映射归属与客户端不一致"));
            }
            row.provider_id.clone_from(&self.device);
            match old.iter().find(|before| same(before, row)) {
                Some(before) if **before == *row => continue,
                Some(_) => edit = true,
                None => create = true,
            }
            if !self.native.allows_port(row.listen_port)
                || !self
                    .store
                    .0
                    .state
                    .db
                    .provider_port_permitted(owner, &self.device, row.listen_port)
                    .await
                    .map_err(unavailable)?
            {
                return Err(ApiError(
                    StatusCode::FORBIDDEN,
                    "业务端口未启用或尚未授权给该客户端",
                ));
            }
        }
        let delete = old
            .iter()
            .any(|before| !rows.iter().any(|r| same(before, r)));
        for (required, path, method) in [
            (create, "/api/v1/mappings", Method::POST),
            (edit, "/api/v1/mappings/{*path}", Method::PUT),
            (delete, "/api/v1/mappings/{*path}", Method::DELETE),
        ] {
            if required {
                self.recheck(owner, path, method).await?;
            }
        }
        settings.mappings.retain(|r| r.provider_id != self.device);
        settings.mappings.extend(rows);
        NeutrinoMappings::try_from(settings.mappings.as_slice()).map_err(|_| {
            ApiError(
                StatusCode::BAD_REQUEST,
                "映射字段无效、超出上限或协议与端口重复",
            )
        })
    }
}
