//! 按签发资源所属账号列出可用的 DNS 凭据，不返回密文或认证字段。

use super::credentials_shared::acme_provider;
use crate::{Api, failure};
use axum::Json;
use serde_json::json;
use tunnel_session::State;

pub(crate) async fn credential_choices(state: &State, owner: &str) -> Api {
    let items: Vec<_> = state
        .db
        .ddns_credentials(owner)
        .await
        .map_err(failure)?
        .into_iter()
        .filter_map(|row| {
            let provider = acme_provider(&row.provider)?;
            Some(json!({"credential_id": row.credential_id, "provider": provider}))
        })
        .collect();
    Ok(Json(json!({"items": items})))
}
