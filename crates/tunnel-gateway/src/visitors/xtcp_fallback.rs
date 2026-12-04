//! 托管 XTCP 备用路径须通过主路径和 STCP 备用路径的独立授权。

use crate::private_access::{VisitAuthorization, VisitRequest, authorize_visit, grant_deadline};
use anyhow::Result;
use std::{future::pending, net::IpAddr};
use tunnel_protocol::managed_visitors::Kind;
use tunnel_session::{State, VisitorRoute};
use tunnel_storage::Client;

pub(super) async fn select(
    state: &State,
    identity: (&Client, &str),
    (source, port): (IpAddr, u16),
    (primary, request): (&VisitAuthorization, &VisitRequest),
) -> Result<Option<VisitAuthorization>> {
    if request.kind != Kind::Xtcp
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
    let backup = VisitRequest {
        grant: request.grant,
        kind: Kind::Stcp,
        peer: None,
    };
    match authorize_visit(state, identity, &path, &backup, source, port).await? {
        Ok(backup) if backup.owner == primary.owner => Ok(Some(backup)),
        _ => Ok(None),
    }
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
