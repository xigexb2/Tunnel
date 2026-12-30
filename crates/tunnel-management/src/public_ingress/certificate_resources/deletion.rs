//! 删除独立证书，逐项报告关联、并发变更及签发占用。
use super::{
    Api, ApiError, AppState, Arc, Deserialize, HeaderMap, Json, Path, Permission, State,
    StatusCode, auth, failure, json, write_guard,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CertificateDeleteInput {
    ids: Vec<String>,
    revisions: Option<std::collections::HashMap<String, i64>>,
}

pub(super) async fn remove(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.write().await;
    let owner = (account.role != "admin").then_some(account.username.as_str());
    let resource = state
        .db
        .public_certificate_resources(owner)
        .await
        .map_err(failure)?
        .into_iter()
        .find(|item| item.id == id);
    let Some(resource) = resource else {
        return Err(ApiError(StatusCode::NOT_FOUND, "SSL证书不存在"));
    };
    let blockers = state
        .db
        .public_certificate_delete_blockers(&id, &resource.owner)
        .await
        .map_err(failure)?;
    if !blockers.is_empty() {
        tracing::info!(certificate_id = %id, blockers = blockers.len(), "拒绝删除仍被引用的SSL证书");
        return Err(ApiError(StatusCode::CONFLICT, "证书仍被域名或历史版本引用"));
    }
    let deleted = state
        .db
        .delete_public_certificate(&id, &resource.owner, resource.revision)
        .await
        .map_err(failure)?;
    if !deleted {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "证书已变化或正在签发，请刷新后重试",
        ));
    }
    state.domain_certificates_changed.send_replace(());
    state
        .history
        .operation(&account.username, &id, "delete", "public_certificate");
    Ok(Json(json!({"deleted": true})))
}

pub(super) async fn remove_batch(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<CertificateDeleteInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    if input.ids.is_empty()
        || input.ids.len() > 100
        || input
            .ids
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != input.ids.len()
        || input.revisions.as_ref().is_some_and(|values| {
            values.len() != input.ids.len() || input.ids.iter().any(|id| !values.contains_key(id))
        })
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "证书删除数量无效"));
    }
    let _guard = state.mapping_gate.write().await;
    let owner = (account.role != "admin").then_some(account.username.as_str());
    let resources = state
        .db
        .public_certificate_resources(owner)
        .await
        .map_err(failure)?;
    let mut deleted = 0;
    let mut blocked = Vec::new();
    for id in input.ids {
        let Some(resource) = resources.iter().find(|item| item.id == id) else {
            blocked.push(json!({"id": id, "reason": "not_found"}));
            continue;
        };
        if input
            .revisions
            .as_ref()
            .and_then(|values| values.get(&id))
            .is_some_and(|value| *value != resource.revision)
        {
            blocked.push(json!({"id": id, "reason": "changed"}));
            continue;
        }
        if matches!(resource.status.as_str(), "running" | "queued") {
            blocked.push(json!({"id":id,"blockers":[{"certificate_id":id,"kind":"issuance","resource":resource.status}]}));
            continue;
        }
        let resource_owner = &resource.owner;
        let blockers = state
            .db
            .public_certificate_delete_blockers(&id, resource_owner)
            .await
            .map_err(failure)?;
        if !blockers.is_empty() {
            blocked.push(json!({"id":id,"blockers":blockers}));
            continue;
        }
        if state
            .db
            .delete_public_certificate(&id, resource_owner, resource.revision)
            .await
            .map_err(failure)?
        {
            deleted += 1;
            state
                .history
                .operation(&account.username, &id, "delete", "public_certificate");
        } else {
            blocked.push(json!({"id":id, "reason":"changed"}));
        }
    }
    Ok(Json(json!({"deleted":deleted,"blocked":blocked})))
}
