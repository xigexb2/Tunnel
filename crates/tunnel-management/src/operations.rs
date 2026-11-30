//! 访问者运维和代理诊断只返回当前账号有权限查看的资源。

use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{Query, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_protocol::PrivateKind;
use tunnel_session::State;
use tunnel_storage::VisitorInput;

mod link_diagnostics;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/visitors", get(visitors).put(save).delete(remove))
        .route("/api/v1/visitors/config", get(export))
        .route("/api/v1/proxy-diagnostics", get(diagnostics))
        .route(
            "/api/v1/proxy-diagnostics/link",
            get(link_diagnostics::inspect).post(link_diagnostics::probe),
        )
}

#[derive(Deserialize)]
struct Remove {
    path: String,
    device: String,
}

#[derive(Deserialize)]
struct Export {
    device: String,
}

async fn visitors(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    let rows = state
        .db
        .visitor_access_list(&account.username)
        .await
        .map_err(failure)?;
    Ok(Json(json!(rows)))
}

async fn save(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<VisitorInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let _guard = state.mapping_gate.write().await;
    if !state
        .db
        .save_visitor_access(&account.username, &input)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "未找到可授权的 WSS 映射"));
    }
    if !input.enabled {
        state
            .stop_visitor_route(&account.username, &input.path, &input.device)
            .await;
    }
    state.history.operation(
        &account.username,
        &input.path,
        "visitor_access_saved",
        "success",
    );
    Ok(Json(json!({ "enabled": input.enabled })))
}

async fn remove(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<Remove>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let _guard = state.mapping_gate.write().await;
    if !state
        .db
        .remove_visitor_access(&account.username, &input.path, &input.device)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "未找到额外授权，默认访问者可在编辑中停用",
        ));
    }
    state
        .stop_visitor_route(&account.username, &input.path, &input.device)
        .await;
    state.history.operation(
        &account.username,
        &input.path,
        "revoke_visitor_grant",
        "success",
    );
    Ok(Json(json!({ "deleted": true })))
}

async fn export(
    AppState(state): AppState<Arc<State>>,
    Query(input): Query<Export>,
    headers: HeaderMap,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    let rows = state
        .db
        .visitor_access_list(&account.username)
        .await
        .map_err(failure)?;
    let mut config = Vec::new();
    for row in rows.into_iter().filter(|row| row.device == input.device) {
        if let Some(listen) = row.listen {
            let mut visitor = json!({
                "name": row.path,
                "path": row.path,
                "listen": listen,
                "protocol": row.kind,
                "enabled": row.enabled && row.mapping_enabled,
            });
            if PrivateKind::from_name(&row.kind).is_some() {
                let digest = tunnel_pki::fingerprint(row.path.as_bytes()).to_ascii_lowercase();
                visitor["secret_file"] = json!(format!("secrets/mapping-{digest}.key"));
            }
            config.push(visitor);
        }
    }
    Ok(Json(json!({ "visitors": config })))
}

async fn diagnostics(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    let owner = &account.username;
    let (mut mappings, native_mappings, access) = tokio::try_join!(
        state.db.mappings(owner),
        state.db.native_mappings(owner),
        state.db.visitor_access_list(owner),
    )
    .map_err(failure)?;
    mappings.extend(native_mappings);
    let allowed = access.into_iter().filter(|row| row.enabled).fold(
        HashMap::<String, usize>::new(),
        |mut counts, row| {
            *counts.entry(row.path).or_default() += 1;
            counts
        },
    );
    let metrics: HashMap<_, _> = state.route_metrics(owner).await.into_iter().collect();
    let providers: HashMap<_, _> = {
        let controls = state.controls.lock().await;
        mappings
            .iter()
            .filter_map(|mapping| {
                controls
                    .get(&mapping.provider)
                    .map(|control| (mapping.provider.clone(), (control.udp_session, control.p2p)))
            })
            .collect()
    };

    let mut result = Vec::<Value>::with_capacity(mappings.len());
    for mapping in mappings {
        let listening = match mapping.port {
            Some(_) => native.listening(owner, &mapping.path).await,
            None => mapping.enabled,
        };
        let provider = providers.get(&mapping.provider);
        let visitors = allowed.get(&mapping.path).copied().unwrap_or_default();
        let statistics = metrics.get(&mapping.path);
        let (status, detail) = match (mapping.enabled, listening, provider) {
            (false, _, _) => ("disabled", "映射已停用"),
            (true, false, _) => (
                "listen_unavailable",
                "公网监听未就绪，请检查端口占用与入口配置",
            ),
            (true, true, None) => ("provider_offline", "提供端的控制连接未上线"),
            (true, true, Some((false, _)))
                if (mapping.kind == "udp" && mapping.port.is_some()) || mapping.kind == "sudp" =>
            {
                ("provider_unsupported", "此映射需要提供端支持多报文会话")
            }
            (true, true, Some(_)) if mapping.port.is_none() && visitors == 0 => {
                ("visitor_required", "该映射暂无启用的访问者")
            }
            (true, true, Some(_)) if statistics.is_some_and(|m| m.p2p.active > 0) => {
                ("active", "有活跃的 XTCP 直连会话")
            }
            (true, true, Some(_)) if statistics.is_some_and(|m| m.active > 0) => {
                ("active", "有活跃转发会话")
            }
            (true, true, Some(_)) if statistics.is_some_and(|m| m.failed > 0) => (
                "past_failures",
                "曾发生工作连接失败，请检查目标地址和提供端日志",
            ),
            (true, true, Some(_)) => ("ready", "入口与提供端已就绪"),
        };
        let p2p = (mapping.kind == "xtcp").then(|| {
            let metrics = statistics.map(|metrics| metrics.p2p).unwrap_or_default();
            let last_failure = metrics.last_failure;
            json!({
                "enabled": state.p2p_enabled.load(std::sync::atomic::Ordering::Relaxed),
                "provider_ready": provider.is_some_and(|(_, p2p)| *p2p),
                "active": metrics.active,
                "established": metrics.established.to_string(),
                "failed": metrics.failed.to_string(),
                "fallback": metrics.fallback.to_string(),
                "direct_to_relay": metrics.direct_to_relay.to_string(),
                "relay_to_direct": metrics.relay_to_direct.to_string(),
                "last_path": metrics.last_path.map(|path| path.code()),
                "last_failure": last_failure.map(|failure| failure.stage.code()),
                "last_failure_detail": last_failure.and_then(|failure| failure.stage.detail()),
                "last_failure_ms": last_failure.map(|failure| failure.elapsed_ms),
                "last_failure_probe": last_failure.and_then(|failure| failure.probe).map(|probe| {
                    json!({ "visitor": probe.visitor.code(), "provider": probe.provider.code() })
                }),
            })
        });
        result.push(json!({
            "path": mapping.path, "label": mapping.label, "protocol": mapping.kind,
            "port": mapping.port, "provider": mapping.provider, "target": mapping.target,
            "visitor_count": if mapping.port.is_some() { None } else { Some(visitors) },
            "state": status, "detail": detail,
            "active": statistics.map_or(0, |m| m.active),
            "established": statistics.map_or(0, |m| m.established).to_string(),
            "failed": statistics.map_or(0, |m| m.failed).to_string(),
            "p2p": p2p,
            "bandwidth": {
                "supported": mapping.kind != "xtcp",
                "limits": statistics.map(|metrics| metrics.bandwidth).unwrap_or_default(),
            },
        }));
    }
    result.sort_unstable_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    Ok(Json(json!(result)))
}
