//! 托管 XTCP 备用路径须通过主路径和 STCP 备用路径的独立授权。

use crate::private_access::{VisitAuthorization, VisitRequest, authorize_visit, grant_deadline};
use anyhow::Result;
use std::{future::pending, net::SocketAddr};
use tunnel_protocol::managed_visitors::Kind;
use tunnel_session::{State, VisitorRoute};
use tunnel_storage::Client;

pub(super) async fn select(
    state: &State,
    identity: (&Client, &str),
    (source, port): (SocketAddr, u16),
    (primary, request): (&VisitAuthorization, &VisitRequest),
) -> Result<Option<VisitAuthorization>> {
    if request.kind != Kind::Xtcp
        || primary.managed_life.endpoint().is_some()
        || state
            .route_quota(&primary.owner, &primary.mapping.path)
            .await
            .is_some()
    {
        return Ok(None);
    }
    let Some(path) = state
        .db
        .xtcp_fallback_path((&primary.owner, &primary.mapping.path, &identity.0.id))
        .await?
    else {
        return Ok(None);
    };
    let peer = primary
        .managed_life
        .business_addresses(request.peer)
        .map(|(peer, _)| peer);
    let backup = VisitRequest {
        grant: request.grant,
        kind: Kind::Stcp,
        peer,
    };
    let Ok(backup) = authorize_visit(state, identity, &path, &backup, source, port).await? else {
        return Ok(None);
    };
    let needs_source = backup
        .mapping
        .target_adapter
        .as_ref()
        .is_some_and(|adapter| adapter.uses_source());
    // 备用目标需要来源时，两条当前租约均须同意转发该地址。
    let source_allowed = !needs_source || backup.managed_life.business_addresses(peer).is_some();
    Ok((backup.owner == primary.owner && source_allowed).then_some(backup))
}

pub(super) async fn cancelled(primary: Option<(VisitAuthorization, VisitorRoute)>) {
    let Some((access, mut route)) = primary else {
        return pending().await;
    };
    let mut admission = route.admission();
    tokio::select! {
        _ = route.cancelled() => (),
        _ = admission.changed() => (),
        _ = grant_deadline(access.grant_expiry) => (),
        _ = access.managed_life.cancelled() => (),
    }
}
