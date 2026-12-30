//! 预览仅观察配置和当前网关状态，实际套接字在应用时统一预留。

use super::{Entry, compile::BindingSnapshot};
use crate::{
    ApiError, failure,
    mappings::{
        admission_changed, relay, revokes_sessions, validate_port_choice, validate_transition,
    },
};
use axum::http::StatusCode;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use tunnel_storage::{self as store, Mapping};

pub(super) async fn entry(
    state: &State,
    native: &NativeIngress,
    owner: &str,
    desired: Mapping,
    security: BindingSnapshot,
    conflict: bool,
) -> Result<Entry, ApiError> {
    let shape_valid = store::validate_mapping(&desired).is_ok();
    let db = &state.db;
    let path = &desired.path;
    let previous = db.mapping(owner, path).await.map_err(failure)?;
    let action = match &previous {
        None => "create",
        Some(row) if row == &desired => "unchanged",
        Some(_) => "update",
    };
    let mut errors = Vec::new();
    if !shape_valid {
        errors.push(
            desired
                .validate_details()
                .err()
                .unwrap_or("映射字段无效，请核对标识、协议、目标及端口配置"),
        );
    }
    if let Some(row) = &previous
        && let Err(error) = validate_transition(row, &desired)
    {
        errors.push(error.1);
    }
    let direct = desired.provider == store::SERVER_PROVIDER;
    let provider = direct
        || db
            .owns_native_client(owner, &desired.provider)
            .await
            .map_err(failure)?;
    let provider_revoked = !direct
        && provider
        && db
            .device_revoked(&desired.provider)
            .await
            .map_err(failure)?;
    if !provider || (desired.enabled && provider_revoked) {
        errors.push("请选择本账号未吊销的提供端");
    }

    let mut backends = Vec::new();
    let mut permitted = true;
    let mut available = true;
    if desired.port.is_some() {
        backends = db
            .native_route_backends(owner, path)
            .await
            .map_err(failure)?;
        if store::validate_native_backends(&desired, &backends).is_err() {
            errors.push("附加目标与映射协议或主目标冲突");
        }
        let endpoint_changed = previous
            .as_ref()
            .is_none_or(|row| row.port != desired.port || row.provider != desired.provider);
        if desired.enabled || endpoint_changed {
            if let Err(error) = validate_port_choice(native, &desired) {
                errors.push(error.1);
            }
            permitted = db
                .native_port_permitted_for(owner, &desired, &backends)
                .await
                .map_err(failure)?;
            if !permitted {
                errors.push("端口池未授权该映射的端口及提供端");
            }
        }
        available = db
            .native_port_available(owner, &desired)
            .await
            .map_err(failure)?;
        if !available || conflict {
            errors.push("同协议端口已分配或在清单中重复");
        }
    }
    if security.missing {
        errors.push("映射绑定的安全组不可用");
    }
    if let Some(protocol) = desired.relay_protocol {
        let providers = std::iter::once(desired.provider.as_str())
            .chain(backends.iter().map(|backend| backend.provider.as_str()));
        for id in providers {
            match relay::validate_provider_mode(state, owner, id, protocol).await {
                Ok(()) => {}
                Err(error) if matches!(error.0, StatusCode::BAD_REQUEST | StatusCode::CONFLICT) => {
                    if !errors.contains(&error.1) {
                        errors.push(error.1);
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
    let capabilities = capabilities(state, &desired, &backends).await;
    if capabilities == "unsupported" && action != "unchanged" {
        errors.push("在线设备不支持映射所需的能力");
    }
    let closes_sessions = action == "update"
        && previous.as_ref().is_some_and(|row| {
            revokes_sessions(row, &desired, !backends.is_empty())
                || (row.kind == "udp" && row.port != desired.port)
        });
    let sessions = state.route_metric(owner, path).await;
    let active_sessions = sessions.map_or(0, |item| item.active.saturating_add(item.p2p.active));
    let access_may_expand = desired.enabled
        && previous.as_ref().is_none_or(|row| {
            !row.enabled
                || row.port != desired.port
                || row.kind != desired.kind
                || admission_changed(row, &desired)
                || row.provider != desired.provider
                || row.apply_global_security_group != desired.apply_global_security_group
                || row.apply_client_security_group != desired.apply_client_security_group
                || row.target != desired.target
                || row.target_settings() != desired.target_settings()
        });
    let grants = if desired.port.is_none() {
        db.mapping_visitor_configuration(owner, path)
            .await
            .map_err(failure)?
    } else {
        Vec::new()
    };
    if grants
        .iter()
        .any(|(device, ..)| device == &desired.provider)
    {
        errors.push("请选择未获得本映射访问授权的提供端");
    }
    let temporary =
        if shape_valid && tunnel_protocol::PrivateKind::from_name(&desired.kind).is_some() {
            db.private_grants(owner, path).await.map_err(failure)?
        } else {
            Vec::new()
        };
    let dependencies = serde_json::to_vec(&(
        &security.revisions,
        &backends,
        permitted,
        available,
        provider,
        provider_revoked,
        grants,
        temporary,
    ))
    .map(|data| tunnel_pki::fingerprint(&data))
    .map_err(failure)?;
    Ok(Entry {
        desired,
        previous,
        action,
        closes_sessions,
        active_sessions,
        access_may_expand,
        protected: security.protected,
        capabilities,
        errors,
        dependencies,
        backends,
    })
}

async fn capabilities(
    state: &State,
    desired: &Mapping,
    backends: &[store::NativeBackend],
) -> &'static str {
    if desired.provider == store::SERVER_PROVIDER
        || (!desired.enabled
            && desired.relay_protocol.is_none()
            && desired.relay_compression.is_none())
    {
        return "not_required";
    }
    if desired
        .relay_protocol
        .is_some_and(|protocol| !state.relay_protocols.contains(protocol))
    {
        return "unsupported";
    }
    let udp = desired.enabled
        && ((desired.kind == "udp" && desired.port.is_some()) || desired.kind == "sudp");
    let proxy = desired.enabled && desired.proxy_protocol.is_some();
    let custom_headers = desired.enabled
        && desired
            .target_adapter
            .as_ref()
            .is_some_and(|adapter| !adapter.request_headers.is_empty());
    let controls = state.controls.lock().await;
    let providers =
        std::iter::once(&desired.provider).chain(backends.iter().map(|row| &row.provider));
    let mut pending = false;
    for id in providers {
        match controls.get(id) {
            Some(control)
                if (udp && !control.udp_session)
                    || (custom_headers && !control.target_headers)
                    || (proxy
                        && !(if udp {
                            control.proxy_udp
                        } else {
                            control.proxy_protocol
                        }))
                    || (desired.relay_compression.is_some()
                        && control.relay_compression.is_none())
                    || desired.relay_protocol.is_some_and(|protocol| {
                        !relay::supports(control.relay_protocols, protocol)
                    }) =>
            {
                return "unsupported";
            }
            Some(_) => {}
            None => pending = true,
        }
    }
    if pending { "offline" } else { "compatible" }
}
