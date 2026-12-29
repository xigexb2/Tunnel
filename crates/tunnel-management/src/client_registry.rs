//! 按账号提供客户端注册表、管理快照、运行扩展和证书轮换

pub(crate) mod extensions;
pub(crate) mod mqtt_profiles;
pub(crate) mod rotation;
pub(crate) mod types;

use axum::{
    Extension, Json,
    extract::{Query, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    sync::{Arc, atomic::Ordering},
};
use tunnel_authorization::Permission;
use tunnel_protocol::{device_profile::DeviceProfile, relay_protocol::RelayProtocols};
use tunnel_session::{ClientProtocol, Control, ResourceSample, State};
use tunnel_storage::Client;
use uuid::Uuid;

use crate::{Api, ApiError, accounts::auth, failure};

const DEFAULT_PAGE_SIZE: u32 = 10;
const MAX_PAGE_SIZE: u32 = 100;
const BATCH_SIZE: usize = 256;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Filters {
    keyword: String,
    status: Option<String>,
    client_type: Option<tunnel_storage::ClientType>,
    page: Option<u32>,
    page_size: Option<u32>,
}

pub(crate) async fn list(
    AppState(state): AppState<Arc<State>>,
    store: Option<Extension<crate::compat_clients::CompatClients>>,
    headers: HeaderMap,
    Query(filters): Query<Filters>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let keyword = filters.keyword.trim();
    let page = filters.page.unwrap_or(1);
    let page_size = filters.page_size.unwrap_or(DEFAULT_PAGE_SIZE);
    if page == 0
        || !(1..=MAX_PAGE_SIZE).contains(&page_size)
        || keyword.chars().count() > 128
        || filters
            .status
            .as_deref()
            .is_some_and(|status| !matches!(status, "online" | "offline"))
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "客户端列表筛选条件无效"));
    }
    let keyword = keyword.to_lowercase();
    let skip = u64::from(page - 1) * u64::from(page_size);
    let presence = presence(&state).await;
    let availability = types::Availability::load(store.as_ref()).await?;
    let mut total = 0_u64;
    let mut cursor = (String::new(), String::new());
    let mut selected = Vec::with_capacity(page_size as usize);
    loop {
        let batch = state
            .db
            .client_batch(&account.username, &cursor, BATCH_SIZE as i64)
            .await
            .map_err(failure)?;
        let length = batch.len();
        let Some(last) = batch.last() else { break };
        cursor = (last.label.clone(), last.id.clone());
        for client in batch {
            let online = presence.contains(client.id.as_str());
            if filters
                .client_type
                .is_none_or(|kind| kind == client.client_type)
                && matches(&client, online, &keyword, filters.status.as_deref())
            {
                if total >= skip && selected.len() < page_size as usize {
                    selected.push((client, online));
                }
                total += 1;
            }
        }
        if length < BATCH_SIZE {
            break;
        }
    }
    let recent = state
        .client_protocols
        .read(selected.iter().map(|(client, _)| client.id.as_str()))
        .await;
    let controls = control_views(
        &state,
        selected.iter().map(|(client, _)| client.id.as_str()),
    )
    .await;
    let items: Vec<_> = selected
        .into_iter()
        .zip(controls)
        .map(|((client, online), active)| {
            let last = Uuid::parse_str(&client.id)
                .ok()
                .and_then(|id| recent.get(&id));
            describe(
                &client,
                online,
                active.as_ref(),
                last,
                &state,
                &availability,
            )
        })
        .collect();
    Ok(Json(
        json!({"items": items, "total": total, "page": page, "page_size": page_size}),
    ))
}

async fn presence(state: &State) -> HashSet<String> {
    // 分批读取数据库时使用同一份在线状态，避免跨页计数口径变化。
    let mut devices = state.compat_online.snapshot();
    devices.extend(state.controls.lock().await.keys().cloned());
    devices
}

fn matches(client: &Client, online: bool, keyword: &str, status: Option<&str>) -> bool {
    status.is_none_or(|status| online == (status == "online"))
        && (keyword.is_empty()
            || client.id.to_lowercase().contains(keyword)
            || client.label.to_lowercase().contains(keyword))
}

/// 查询当前账号的设备，再关联运行会话和最近观测状态，用于选择器与实时快照
pub(crate) async fn options(
    AppState(state): AppState<Arc<State>>,
    store: Option<Extension<crate::compat_clients::CompatClients>>,
    headers: HeaderMap,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let rows = state.db.clients(&account.username).await.map_err(failure)?;
    let availability = types::Availability::load(store.as_ref()).await?;
    let compat_online = state.compat_online.snapshot();
    let recent = state
        .client_protocols
        .read(rows.iter().map(|client| client.id.as_str()))
        .await;
    let controls = control_views(&state, rows.iter().map(|client| client.id.as_str())).await;
    let response: Vec<_> = rows
        .into_iter()
        .zip(controls)
        .map(|(client, active)| {
            let last = Uuid::parse_str(&client.id)
                .ok()
                .and_then(|id| recent.get(&id));
            describe(
                &client,
                active.is_some() || compat_online.contains(&client.id),
                active.as_ref(),
                last,
                &state,
                &availability,
            )
        })
        .collect();
    Ok(Json(Value::Array(response)))
}

/// 控制会话仅在复制展示字段期间加锁。客户端资料由共享引用持有，JSON 在锁外构建。
struct ControlView {
    resources: Option<ResourceSample>,
    peer_generation: u8,
    profile: Option<Arc<DeviceProfile>>,
    heartbeat_secs: Option<u16>,
    certificate: String,
    udp_session: bool,
    proxy_protocol: bool,
    p2p: bool,
    snapshots: bool,
    relay_protocols: Option<RelayProtocols>,
    relay_compression: Option<bool>,
}

impl From<&Control> for ControlView {
    fn from(active: &Control) -> Self {
        Self {
            // 同一批次仅复制本代控制连接的最近有效样本，不复制历史和跨设备数据。
            resources: active.latest_device_resources(),
            peer_generation: active.peer_generation,
            profile: active.profile.clone(),
            heartbeat_secs: active.heartbeat_secs,
            certificate: active.certificate.clone(),
            udp_session: active.udp_session,
            proxy_protocol: active.proxy_protocol,
            p2p: active.p2p,
            snapshots: active.snapshots.is_some(),
            relay_protocols: active.relay_protocols,
            relay_compression: active.relay_compression,
        }
    }
}

async fn control_views<'a>(
    state: &State,
    ids: impl Iterator<Item = &'a str>,
) -> Vec<Option<ControlView>> {
    let controls = state.controls.lock().await;
    ids.map(|id| controls.get(id).map(ControlView::from))
        .collect()
}

fn describe(
    client: &Client,
    online: bool,
    active: Option<&ControlView>,
    last: Option<&ClientProtocol>,
    state: &State,
    availability: &types::Availability,
) -> Value {
    let relays = active.and_then(|control| control.relay_protocols);
    let access = client.mqtt_access.as_ref().map_or_else(
        || json!({"type": "direct"}),
        |binding| json!({"type": "mqtt", "profile_id": binding.profile_id, "authentication": binding.authentication}),
    );
    json!({
        "id": client.id,
        "label": client.label,
        "note": client.note,
        "apply_global_security_group": client.apply_global_security_group,
        "client_type": client.client_type,
        "protocol_enabled": availability.enabled(client.client_type),
        "has_legacy_neutrino": availability.has_legacy_binding(client),
        "rotate": client.rotate != 0,
        "online": online,
        "resources": active.filter(|_| online).and_then(|control| control.resources.as_ref()),
        "access": access,
        "certificate": active.map(|control| &control.certificate),
        "peer_generation": active.map(|control| control.peer_generation),
        "last_peer_generation": last.map(|observation| observation.generation),
        "last_connected_at": last.map(|observation| observation.connected_at_ms),
        "control_heartbeat_secs": active.and_then(|control| control.heartbeat_secs),
        "profile": active.and_then(|control| control.profile.as_deref()),
        "capabilities": active.map(|control| json!({
            "udp_session": control.udp_session,
            "proxy_protocol": control.proxy_protocol,
            "p2p": control.p2p && state.p2p_enabled.load(Ordering::Relaxed),
            "config_snapshot": control.snapshots,
        })),
        "relay_protocols": relays.into_iter().flat_map(|protocols| protocols.iter())
            .filter(|protocol| state.relay_protocols.contains(*protocol)).collect::<Vec<_>>(),
        "default_relay_protocol": relays.map(|protocols| protocols.default_protocol())
            .filter(|protocol| state.relay_protocols.contains(*protocol)),
        "default_relay_compression": active.and_then(|control| control.relay_compression),
    })
}
