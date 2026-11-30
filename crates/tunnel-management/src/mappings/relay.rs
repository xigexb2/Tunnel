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
    if row.relay_protocol.is_none() {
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
    validate(
        state,
        owner,
        row.relay_protocol,
        std::iter::once(row.provider.as_str())
            .chain(backends.iter().map(|backend| backend.provider.as_str())),
    )
    .await
}

pub(crate) async fn validate<'a>(
    state: &State,
    owner: &str,
    selected: Option<RelayProtocol>,
    providers: impl Iterator<Item = &'a str> + Send,
) -> Result<(), ApiError> {
    let Some(selected) = selected else {
        return Ok(());
    };
    if !state.relay_protocols.contains(selected) {
        return Err(ApiError(StatusCode::CONFLICT, "网关未启用所选工作中继协议"));
    }
    let mut ids = Vec::new();
    for id in providers {
        if !state.db.owns_provider(owner, id).await.map_err(failure)? {
            return Err(ApiError(StatusCode::BAD_REQUEST, "请选择本账号的提供端"));
        }
        ids.push(id);
    }
    let controls = state.controls.lock().await;
    if ids.into_iter().any(|id| {
        controls
            .get(id)
            .is_some_and(|control| !supports(control.relay_protocols, selected))
    }) {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "在线提供端不支持映射指定的工作中继协议",
        ));
    }
    Ok(())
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
    let mut members = members.into_iter().map(|protocols| {
        let protocols = protocols?;
        let protocol = selected.unwrap_or_else(|| protocols.default_protocol());
        (state.relay_protocols.contains(protocol) && protocols.contains(protocol))
            .then_some(protocol)
    });
    let first = members.next().flatten()?;
    members
        .all(|protocol| protocol == Some(first))
        .then_some(first)
}
