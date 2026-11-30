//! 按映射提供分段证据，响应只包含受控结果代码和时间。

use crate::{Api, ApiError, GatewayRotation, auth, failure, write_guard};
use axum::{
    Extension, Json,
    extract::{Query, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::sync::{Semaphore, watch};
use tunnel_authorization::Permission;
use tunnel_gateway::{
    NativeIngress,
    diagnostics::{self, TcpProbe},
};
use tunnel_session::{DeviceUse, State, VisitorRoute};
use tunnel_storage::Mapping;

static PROBE_SLOTS: Semaphore = Semaphore::const_new(4);

#[derive(Deserialize)]
pub(super) struct Selection {
    path: String,
}

#[derive(Serialize)]
struct Stage {
    stage: &'static str,
    status: &'static str,
    source: &'static str,
}

enum ProbeAuthorization {
    Native(watch::Receiver<()>),
    Visitor(VisitorRoute, DeviceUse, i64),
    Revoked,
}

impl ProbeAuthorization {
    async fn cancelled(self) {
        match self {
            Self::Native(mut route) => {
                let _ = route.changed().await;
            }
            Self::Visitor(mut route, device, expires) => tokio::select! {
                _ = route.cancelled() => (),
                _ = device.cancelled() => (),
                _ = tokio::time::sleep(Duration::from_secs(expires.saturating_sub(tunnel_pki::now()).max(0) as u64)), if expires != 0 => (),
            },
            Self::Revoked => (),
        }
    }
}

impl Stage {
    const fn new(stage: &'static str, status: &'static str, source: &'static str) -> Self {
        Self {
            stage,
            status,
            source,
        }
    }
}

pub(super) async fn inspect(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    rotation: Option<Extension<Arc<GatewayRotation>>>,
    Query(selection): Query<Selection>,
    headers: HeaderMap,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    report(
        &state,
        &native,
        rotation,
        &account.username,
        &selection.path,
        false,
    )
    .await
}

pub(super) async fn probe(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    rotation: Option<Extension<Arc<GatewayRotation>>>,
    Query(selection): Query<Selection>,
    headers: HeaderMap,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let _slot = PROBE_SLOTS.try_acquire().map_err(|_| {
        ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "链路诊断正在运行，请稍后重试",
        )
    })?;
    report(
        &state,
        &native,
        rotation,
        &account.username,
        &selection.path,
        true,
    )
    .await
}

async fn report(
    state: &State,
    native: &NativeIngress,
    rotation: Option<Extension<Arc<GatewayRotation>>>,
    owner: &str,
    path: &str,
    active: bool,
) -> Api {
    tunnel_protocol::validate_path(path).map_err(failure)?;
    let guard = state.mapping_gate.read().await;
    let mapping = state
        .db
        .mapping(owner, path)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "未找到映射"))?;
    let now = tunnel_pki::now();
    let certificate = rotation.map(|Extension(rotation)| rotation.subscribe().borrow().expires_at);
    let native_route = mapping.port.is_some();
    let ingress = match (mapping.enabled, native_route) {
        (false, _) => "disabled",
        (true, true) if native.listening(owner, path).await => "listening",
        (true, true) => "not_listening",
        (true, false) if certificate.is_some() => "configured",
        (true, false) => "unobserved",
    };
    let access = state.db.route_access(owner, path).await.map_err(failure)?;
    let source_policy = match access {
        Some(policy) if policy.denies_all_sources() => "source_denied",
        Some(_) => "source_policy",
        None => "unbound",
    };
    let visitor = if native_route {
        None
    } else {
        state
            .db
            .diagnostic_visitor(owner, path, now)
            .await
            .map_err(failure)?
    };
    let visitor_status = if native_route {
        "not_applicable"
    } else if visitor.is_some() {
        "granted"
    } else {
        "visit_not_granted"
    };
    let provider = provider_status(state, &mapping).await.map_err(failure)?;
    let metrics = state.route_metric(owner, path).await;
    let p2p = (mapping.kind == "xtcp").then(|| {
        let status = match metrics.as_ref().and_then(|item| item.p2p.last_path) {
            Some(path) => path.code(),
            None if !state.p2p_enabled.load(Ordering::Relaxed) => "disabled",
            None => "unobserved",
        };
        Stage::new("direct", status, "gateway_runtime")
    });
    let mut relay = Stage::new(
        "relay",
        if metrics.as_ref().is_some_and(|m| m.established > 0) {
            "observed"
        } else {
            "unobserved"
        },
        "gateway_runtime",
    );
    let mut target = Stage::new("target", "unprobed", "gateway_runtime");
    let certificate_status = match certificate {
        Some(expires_at) if expires_at <= now => "expired",
        Some(_) => "valid_until",
        None => "unobserved",
    };
    if active {
        let blocked = if !matches!(ingress, "listening" | "configured") {
            Some("entry_unavailable")
        } else if certificate_status != "valid_until" {
            Some("certificate_unavailable")
        } else if visitor_status == "visit_not_granted" {
            Some("visit_not_granted")
        } else if source_policy != "unbound" {
            // 管理连接的来源地址不能代表实际业务访问者，因此保留来源校验。
            Some(source_policy)
        } else if provider != "online" {
            Some("provider_unavailable")
        } else if !matches!(mapping.kind.as_str(), "tcp" | "stcp" | "xtcp")
            || mapping.proxy_protocol.is_some()
        {
            Some("probe_unsupported")
        } else {
            None
        };
        if let Some(reason) = blocked {
            target = Stage::new("target", reason, "gateway_runtime");
        } else {
            let authorization = if let Some((visitor, expires)) = visitor {
                let (route, _) = state.watch_visitor_route(owner, path, &visitor).await;
                let device = state.register_device_use(&visitor);
                if state.db.device_revoked(&visitor).await.map_err(failure)? {
                    ProbeAuthorization::Revoked
                } else {
                    ProbeAuthorization::Visitor(route, device, expires)
                }
            } else {
                ProbeAuthorization::Native(state.watch_route(owner, path).await.0)
            };
            drop(guard);
            (relay, target) = probe_stages(
                diagnostics::tcp_target(state, &mapping, authorization.cancelled()).await,
            );
        }
    }
    let mut stages = vec![
        Stage::new("entry", ingress, "gateway_runtime"),
        Stage::new("certificate", certificate_status, "gateway_tls"),
        Stage::new("source_authorization", source_policy, "configuration"),
        Stage::new("visitor_authorization", visitor_status, "configuration"),
        Stage::new("provider", provider, "gateway_runtime"),
        relay,
        target,
    ];
    stages.extend(p2p);
    Ok(Json(json!({
        "version": 1, "protocol": mapping.kind, "checked_at": now,
        "completed_at": tunnel_pki::now(), "gateway_expires_at": certificate, "stages": stages,
    })))
}

async fn provider_status(state: &State, mapping: &Mapping) -> anyhow::Result<&'static str> {
    let control = state
        .controls
        .lock()
        .await
        .get(&mapping.provider)
        .map(|session| {
            (
                session.certificate.clone(),
                session.udp_session,
                if mapping.kind == "udp" {
                    session.proxy_udp
                } else {
                    session.proxy_protocol
                },
            )
        });
    if state.db.device_revoked(&mapping.provider).await? {
        return Ok("revoked");
    }
    let Some((certificate, udp_session, proxy_protocol)) = control else {
        return Ok("offline");
    };
    if !state
        .db
        .authorized_device(&certificate)
        .await?
        .is_some_and(|(device, _)| device.id == mapping.provider && device.role == "provider")
    {
        return Ok("certificate_unavailable");
    }
    let udp_required = (mapping.port.is_some() && mapping.kind == "udp") || mapping.kind == "sudp";
    Ok(
        if (udp_required && !udp_session) || (mapping.proxy_protocol.is_some() && !proxy_protocol) {
            "capability_unavailable"
        } else {
            "online"
        },
    )
}

fn probe_stages(result: TcpProbe) -> (Stage, Stage) {
    let (relay, target) = match result {
        TcpProbe::Connected => ("connected", "connected"),
        TcpProbe::TargetFailed => ("connected", "dial_failed"),
        TcpProbe::TargetUnconfirmed => ("connected", "unconfirmed"),
        TcpProbe::RelayUnconfirmed => ("unconfirmed", "unprobed"),
        TcpProbe::Cancelled => ("cancelled", "cancelled"),
    };
    (
        Stage::new("relay", relay, "active_tcp_probe"),
        Stage::new("target", target, "active_tcp_probe"),
    )
}
