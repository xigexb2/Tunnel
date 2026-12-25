//! 独立公网证书资源与域名关联管理接口。

use super::{Api, ApiError, auth, failure, registered_domain, write_guard};
use axum::{
    Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateBindingInput {
    certificate_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateInput {
    name: String,
    owner: String,
    source: String,
    #[serde(default = "default_enabled")]
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateUpdateInput {
    name: String,
    source: String,
    #[serde(default = "default_enabled")]
    enabled: bool,
    revision: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateDeleteInput {
    ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuanceInput {
    provider: String,
    enabled: bool,
    email: String,
    dns_provider: Option<String>,
    credentials: Option<HashMap<String, String>>,
    revision: i64,
}

fn default_enabled() -> bool {
    true
}

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/public-certificates", get(list).post(create))
        .route(
            "/api/v1/public-certificates/{id}",
            put(update).delete(remove),
        )
        .route(
            "/api/v1/public-certificates/{id}/issuance",
            get(read_issuance).put(save_issuance),
        )
        .route("/api/v1/public-certificates/delete", post(remove_batch))
        .route(
            "/api/v1/public-domains/{host}/certificate-binding",
            put(bind),
        )
}

async fn list(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let owner = (account.role != "admin").then_some(account.username.as_str());
    Ok(Json(
        json!({"items": state.db.public_certificate_resources(owner).await.map_err(failure)?}),
    ))
}

async fn read_issuance(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let owner = (account.role != "admin").then_some(account.username.as_str());
    let resource = state
        .db
        .public_certificate_resources(owner)
        .await
        .map_err(failure)?
        .into_iter()
        .find(|item| item.id == id)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "证书资源不存在"))?;
    let config = state
        .db
        .public_certificate_issuance(&id, &resource.owner)
        .await
        .map_err(failure)?;
    Ok(Json(json!({ "config": config })))
}

async fn save_issuance(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<IssuanceInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let owner = (account.role != "admin").then_some(account.username.as_str());
    let resource = state
        .db
        .public_certificate_resources(owner)
        .await
        .map_err(failure)?
        .into_iter()
        .find(|item| item.id == id)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "证书资源不存在"))?;
    let provider = input.provider.trim().to_ascii_lowercase();
    let credentials_input = input.credentials;
    let dns_provider = input
        .dns_provider
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if provider == "http01" && dns_provider.is_some() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "HTTP-01 不需要 DNS 服务商",
        ));
    }
    if provider == "dns01" && dns_provider.is_none() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "DNS-01 需要指定 DNS 服务商",
        ));
    }
    let existing_issuance = state
        .db
        .public_certificate_issuance(&id, &resource.owner)
        .await
        .map_err(failure)?;
    if provider == "dns01"
        && credentials_input.is_none()
        && existing_issuance
            .as_ref()
            .is_some_and(|config| config.dns_provider.as_deref() != dns_provider)
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "更换 DNS 服务商时必须重新填写凭据",
        ));
    }
    let sealed_credentials = match (provider.as_str(), credentials_input) {
        ("http01", Some(credentials)) if !credentials.is_empty() => {
            return Err(ApiError(StatusCode::BAD_REQUEST, "HTTP-01 不需要 DNS 凭据"));
        }
        ("http01", _) => Some(None),
        ("dns01", Some(credentials)) => {
            if credentials.is_empty() {
                return Err(ApiError(StatusCode::BAD_REQUEST, "DNS-01 凭据不能为空"));
            }
            let json = serde_json::to_string(&credentials).map_err(failure)?;
            let cipher = state.domain_key_cipher.as_ref().ok_or(ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "服务端未启用签发凭据保护",
            ))?;
            Some(Some(
                cipher
                    .seal_public_certificate_issuance_credentials(&resource.owner, &id, &json)
                    .map_err(failure)?,
            ))
        }
        ("dns01", None) => None,
        _ => return Err(ApiError(StatusCode::BAD_REQUEST, "签发验证方式无效")),
    };
    let sealed_credentials_ref = match &sealed_credentials {
        None => None,
        Some(None) => Some(None),
        Some(Some(value)) => Some(Some(value.as_str())),
    };
    let _guard = state.mapping_gate.write().await;
    if !state
        .db
        .save_public_certificate_issuance(
            &id,
            &resource.owner,
            &provider,
            input.enabled,
            input.email.trim(),
            dns_provider,
            sealed_credentials_ref,
            input.revision,
        )
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "签发配置版本已变化，请刷新后重试",
        ));
    }
    state.history.operation(
        &account.username,
        &id,
        "update",
        "public_certificate_issuance",
    );
    let config = state
        .db
        .public_certificate_issuance(&id, &resource.owner)
        .await
        .map_err(failure)?;
    Ok(Json(json!({ "config": config })))
}

async fn create(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<CertificateInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    if account.role != "admin" && account.username != input.owner {
        return Err(ApiError(StatusCode::FORBIDDEN, "无权使用指定账号"));
    }
    let id = Uuid::new_v4().to_string();
    let _guard = state.mapping_gate.write().await;
    if !state
        .db
        .create_public_certificate(
            &id,
            &input.owner,
            input.name.trim(),
            input.source.trim(),
            input.enabled,
        )
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "证书名称、域名归属或关联关系无效",
        ));
    }
    state
        .history
        .operation(&account.username, &id, "create", "public_certificate");
    let items = state
        .db
        .public_certificate_resources(Some(&input.owner))
        .await
        .map_err(failure)?;
    let item = items
        .into_iter()
        .find(|item| item.id == id)
        .ok_or(ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "读取新建证书资源失败",
        ))?;
    Ok(Json(json!(item)))
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<CertificateUpdateInput>,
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
        return Err(ApiError(StatusCode::NOT_FOUND, "证书资源不存在"));
    };
    if !state
        .db
        .update_public_certificate(
            &id,
            &resource.owner,
            input.name.trim(),
            input.source.trim(),
            input.enabled,
            input.revision,
        )
        .await
        .map_err(failure)?
    {
        return Err(ApiError(StatusCode::CONFLICT, "证书版本或域名关联已变化"));
    }
    state
        .history
        .operation(&account.username, &id, "update", "public_certificate");
    let item = state
        .db
        .public_certificate_resources(Some(&resource.owner))
        .await
        .map_err(failure)?
        .into_iter()
        .find(|item| item.id == id)
        .ok_or(ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "读取证书资源失败",
        ))?;
    Ok(Json(json!(item)))
}

async fn bind(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(host): Path<String>,
    Json(input): Json<CertificateBindingInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.write().await;
    let domain = registered_domain(&state, &host).await?;
    if account.role != "admin" && domain.owner != account.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "无权修改该域名的证书关联"));
    }
    let changed = match input.certificate_id.as_deref() {
        Some(id) => state
            .db
            .bind_public_certificate_domain(id, &domain.host, &domain.owner, false)
            .await
            .map_err(failure)?,
        None => state
            .db
            .unbind_public_certificate_domain(&domain.host, &domain.owner)
            .await
            .map_err(failure)?,
    };
    if !changed && input.certificate_id.is_some() {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "证书不存在、账号不一致或域名关联已变化",
        ));
    }
    state.domain_certificates_changed.send_replace(());
    state.history.operation(
        &account.username,
        &domain.host,
        if input.certificate_id.is_some() {
            "bind"
        } else {
            "unbind"
        },
        "public_domain_certificate",
    );
    Ok(Json(json!({
        "host": domain.host,
        "certificate_id": input.certificate_id,
        "changed": changed
    })))
}

async fn remove(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.write().await;
    let owner = (account.role != "admin").then_some(account.username.as_str());
    let resource_owner = state
        .db
        .public_certificate_resources(owner)
        .await
        .map_err(failure)?
        .into_iter()
        .find(|item| item.id == id)
        .map(|item| item.owner);
    let Some(resource_owner) = resource_owner else {
        return Err(ApiError(StatusCode::NOT_FOUND, "证书资源不存在"));
    };
    let blockers = state
        .db
        .public_certificate_delete_blockers(&id, &resource_owner)
        .await
        .map_err(failure)?;
    if !blockers.is_empty() {
        tracing::info!(certificate_id = %id, blockers = blockers.len(), "拒绝删除仍被引用的证书资源");
        return Err(ApiError(StatusCode::CONFLICT, "证书仍被域名或历史版本引用"));
    }
    let deleted = state
        .db
        .delete_public_certificate(&id, &resource_owner)
        .await
        .map_err(failure)?;
    if !deleted {
        return Err(ApiError(StatusCode::NOT_FOUND, "证书资源不存在"));
    }
    state.domain_certificates_changed.send_replace(());
    state
        .history
        .operation(&account.username, &id, "delete", "public_certificate");
    Ok(Json(json!({"deleted": true})))
}

async fn remove_batch(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<CertificateDeleteInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    if input.ids.is_empty() || input.ids.len() > 100 {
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
        let resource_owner = resources
            .iter()
            .find(|item| item.id == id)
            .map(|item| item.owner.as_str());
        let Some(resource_owner) = resource_owner else {
            blocked.push(json!({"id": id, "reason": "not_found"}));
            continue;
        };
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
            .delete_public_certificate(&id, resource_owner)
            .await
            .map_err(failure)?
        {
            deleted += 1;
        }
    }
    Ok(Json(json!({"deleted":deleted,"blocked":blocked})))
}
