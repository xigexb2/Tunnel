//! 统一检查映射全部提供端的工作中继能力。

use crate::{ApiError, failure};
use axum::http::StatusCode;
use tunnel_protocol::relay_protocol::{RelayProtocol, RelayProtocols};
use tunnel_session::State;
use tunnel_storage::Mapping;

pub(crate) async fn validate_mapping(
    state: &State,
    owner: &str,
    row: &Mapping,
) -> Result<(), ApiError> {
    let custom_headers = row
        .target_adapter
        .as_ref()
        .is_some_and(|adapter| !adapter.request_headers.is_empty());
    if row.relay_protocol.is_none() && row.relay_compression.is_none() && !custom_headers {
        return Ok(());
    }
    let backends = if row.port.is_some() {
        state
            .db
            .native_route_backends(owner, &row.path)
            .await
            .map_err(failure)?
    } else {
        Vec::new()
    };
    let providers = std::iter::once(row.provider.as_str())
        .chain(backends.iter().map(|backend| backend.provider.as_str()));
    if custom_headers {
        let controls = state.controls.lock().await;
        if providers.clone().any(|id| {
            controls
                .get(id)
                .is_some_and(|control| !control.target_headers)
        }) {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "在线目标客户端尚不支持自定义目标请求头",
            ));
        }
    }
    validate(
        state,
        owner,
        row.relay_protocol,
        row.relay_compression,
        providers,
    )
    .await
}

pub(crate) async fn validate<'a>(
    state: &State,
    owner: &str,
    selected: Option<RelayProtocol>,
    compression: Option<bool>,
    providers: impl Iterator<Item = &'a str> + Send,
) -> Result<(), ApiError> {
    if selected.is_none() && compression.is_none() {
        return Ok(());
    }
    if selected.is_some_and(|protocol| !state.relay_protocols.contains(protocol)) {
        return Err(ApiError(StatusCode::CONFLICT, "网关未启用所选工作中继协议"));
    }
    let mut ids = Vec::new();
    for id in providers {
        if let Some(protocol) = selected {
            validate_provider_mode(state, owner, id, protocol).await?;
        } else if !state
            .db
            .owns_native_client(owner, id)
            .await
            .map_err(failure)?
        {
            return Err(ApiError(StatusCode::BAD_REQUEST, "请选择本账号的提供端"));
        }
        ids.push(id);
    }
    let controls = state.controls.lock().await;
    if ids.iter().copied().any(|id| {
        controls.get(id).is_some_and(|control| {
            selected.is_some_and(|protocol| !supports(control.relay_protocols, protocol))
        })
    }) {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "在线提供端不支持映射指定的工作中继协议",
        ));
    }
    if compression.is_some()
        && ids.iter().any(|id| {
            controls
                .get(*id)
                .is_some_and(|control| control.relay_compression.is_none())
        })
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "在线提供端不支持映射指定的工作中继压缩策略",
        ));
    }
    Ok(())
}

pub(crate) async fn validate_provider_mode(
    state: &State,
    owner: &str,
    provider: &str,
    selected: RelayProtocol,
) -> Result<(), ApiError> {
    if !state
        .db
        .owns_native_client(owner, provider)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "请选择本账号的原生客户端作为提供端",
        ));
    }
    if selected == RelayProtocol::Mqtt {
        let access = state
            .db
            .client_mqtt_access(provider)
            .await
            .map_err(failure)?;
        let enabled = state
            .mqtt_profiles
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        return match access.filter(|access| access.owner == owner) {
            Some(access) if enabled.contains(&access.binding.profile_id) => Ok(()),
            Some(_) => Err(ApiError(
                StatusCode::CONFLICT,
                "提供端配置的 MQTT 中继未启用或已移除",
            )),
            None => Err(ApiError(
                StatusCode::CONFLICT,
                "请为提供端配置 MQTT 接入后再选择 MQTT 中继",
            )),
        };
    }
    match state
        .db
        .client_mqtt_mode(owner, provider)
        .await
        .map_err(failure)?
    {
        Some(true) => Err(ApiError(
            StatusCode::CONFLICT,
            "MQTT 桥接客户端须使用 MQTT 工作中继",
        )),
        Some(_) => Ok(()),
        None => Err(ApiError(StatusCode::BAD_REQUEST, "请选择本账号的提供端")),
    }
}

pub(crate) fn supports(protocols: Option<RelayProtocols>, selected: RelayProtocol) -> bool {
    protocols.is_some_and(|protocols| protocols.contains(selected))
}

pub(crate) fn source(selected: Option<RelayProtocol>) -> &'static str {
    if selected.is_some() {
        "mapping"
    } else {
        "provider"
    }
}

pub(crate) fn effective(
    state: &State,
    selected: Option<RelayProtocol>,
    members: impl IntoIterator<Item = Option<RelayProtocols>>,
) -> Option<RelayProtocol> {
    let members = members.into_iter().map(|protocols| {
        let protocols = protocols?;
        let protocol = selected.unwrap_or_else(|| protocols.default_protocol());
        (state.relay_protocols.contains(protocol) && protocols.contains(protocol))
            .then_some(protocol)
    });
    common(members)
}

pub(crate) fn effective_compression(
    selected: Option<bool>,
    members: impl IntoIterator<Item = Option<bool>>,
) -> Option<bool> {
    common(
        members
            .into_iter()
            .map(|default| default.map(|value| selected.unwrap_or(value))),
    )
}

fn common<T: Copy + Eq>(mut values: impl Iterator<Item = Option<T>>) -> Option<T> {
    let first = values.next().flatten()?;
    values.all(|value| value == Some(first)).then_some(first)
}
