//! 对客户端管理公开协议可用性和旧中微子绑定的存在性，不返回入口凭据。
//!
//! author: xigexb
//! data: 2026-12-12T13:39:50+08:00
//! since: 0.0.2

use axum::{Extension, Json, extract::State as AppState, http::HeaderMap};
use serde_json::json;
use std::{collections::HashSet, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::ClientType;

use crate::{Api, ApiError, accounts::auth, compat_clients::CompatClients, failure};

#[derive(Default)]
pub(crate) struct Availability {
    frp: bool,
    neutrino: bool,
    legacy: HashSet<String>,
}

impl Availability {
    pub(crate) async fn load(
        store: Option<&Extension<CompatClients>>,
    ) -> Result<Arc<Self>, ApiError> {
        let Some(Extension(store)) = store else {
            return Ok(Arc::default());
        };
        store.availability().await.map_err(failure)
    }

    pub(crate) fn from_settings(
        frp: crate::compat_clients::FrpSettings,
        neutrino: crate::compat_clients::NeutrinoSettings,
    ) -> Self {
        let legacy = neutrino
            .credentials
            .into_iter()
            .flatten()
            .map(|row| row.provider_id)
            .chain(neutrino.mappings.into_iter().map(|row| row.provider_id))
            .collect();
        Self {
            frp: frp.enabled,
            neutrino: neutrino.enabled,
            legacy,
        }
    }

    pub(crate) fn enabled(&self, kind: ClientType) -> bool {
        match kind {
            ClientType::Native => true,
            ClientType::Frp => self.frp,
            ClientType::Neutrino => self.neutrino,
        }
    }

    pub(super) fn has_legacy_binding(&self, device: &tunnel_storage::Client) -> bool {
        device.client_type == ClientType::Native && self.legacy.contains(&device.id)
    }
}

pub(crate) async fn list(
    AppState(state): AppState<Arc<State>>,
    store: Option<Extension<CompatClients>>,
    headers: HeaderMap,
) -> Api {
    auth(&state, &headers, Permission::Read).await?;
    let availability = Availability::load(store.as_ref()).await?;
    let types: Vec<_> = [ClientType::Native, ClientType::Frp, ClientType::Neutrino]
        .into_iter()
        .filter(|kind| availability.enabled(*kind))
        .collect();
    Ok(Json(json!({"types":types})))
}
