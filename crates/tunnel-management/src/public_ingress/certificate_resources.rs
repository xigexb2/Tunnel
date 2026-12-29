//! 独立SSL证书与域名关联管理接口。

use super::{Api, ApiError, auth, failure, registered_domain, write_guard};
use axum::{
    Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use uuid::Uuid;

mod deletion;
mod download;
use deletion::{remove, remove_batch};
mod issuance;
mod upload;
mod verify;
use issuance::{read_issuance, save_issuance};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateBindingInput {
    expected_certificate_id: Option<String>,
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
            "/api/v1/public-certificates/{id}/material",
            put(upload::upload).layer(axum::extract::DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/api/v1/public-certificates/{id}/download",
            post(download::export),
        )
        .route(
            "/api/v1/public-certificates/{id}/verify-domains",
            post(verify::domains).layer(axum::extract::DefaultBodyLimit::max(48 * 1024)),
        )
        .route(
            "/api/v1/public-certificates/{id}/issuance",
            get(read_issuance).put(save_issuance),
        )
        .route(
            "/api/v1/public-certificates/{id}/issuance/credentials",
            get(issuance::credentials),
        )
        .route(
            "/api/v1/public-certificates/{id}/issuance/run",
            post(issuance::schedule),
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
    if !matches!(input.source.as_str(), "manual" | "acme") {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "请选择手动上传或自动签发",
        ));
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
            "读取新建SSL证书失败",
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
        return Err(ApiError(StatusCode::NOT_FOUND, "SSL证书不存在"));
    };
    if input.source != resource.source {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "SSL证书创建后不能修改类型",
        ));
    }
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
            "读取SSL证书失败",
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
    let domain = registered_domain(&state, &host).await?;
    if account.role != "admin" && domain.owner != account.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "无权修改该域名的证书关联"));
    }
    if input.expected_certificate_id.is_some()
        && input.expected_certificate_id != domain.certificate_id
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "域名已换证或解绑，请刷新后重试",
        ));
    }
    let material = super::domains::prepare_binding(
        &state,
        input.certificate_id.as_deref(),
        &domain.host,
        &domain.owner,
    )
    .await?;
    let _guard = state.mapping_gate.write().await;
    let current = registered_domain(&state, &host).await?;
    if current.owner != domain.owner || current.certificate_id != domain.certificate_id {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "域名关联已变化，请刷新后重试",
        ));
    }
    let changed = match input.certificate_id.as_deref() {
        Some(id) => state
            .db
            .bind_public_certificate_domain(
                id,
                &domain.host,
                &domain.owner,
                domain.certificate_id.as_deref(),
                material.as_ref(),
            )
            .await
            .map_err(failure)?,
        None => state
            .db
            .unbind_public_certificate_domain(
                &domain.host,
                &domain.owner,
                domain
                    .certificate_id
                    .as_deref()
                    .ok_or(ApiError(StatusCode::CONFLICT, "域名未关联证书"))?,
            )
            .await
            .map_err(failure)?,
    };
    if !changed {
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
