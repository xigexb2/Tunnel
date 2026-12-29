//! 管理域名和上传的公网 TLS 证书，写接口仅返回公开元数据。
use super::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::validate_uploaded_certificate;
use tunnel_session::State;
use tunnel_storage::{
    DomainCertificate, DomainCertificateMaterial, PublicDomain, PublicKind, normalize_public_domain,
};
static CERTIFICATE_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
mod binding;
pub(super) use binding::prepare_binding;
mod deletion;
mod downloads;
mod upload;
pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .merge(downloads::router())
        .route("/api/v1/public-domains", get(list).post(create))
        .route(
            "/api/v1/public-domains/delete",
            post(deletion::remove_batch),
        )
        .route(
            "/api/v1/public-domains/{host}",
            put(update).delete(deletion::remove),
        )
        .route(
            "/api/v1/public-domains/{host}/certificate",
            put(upload::upload_certificate)
                .delete(delete_certificate)
                .layer(DefaultBodyLimit::max(128 * 1024)),
        )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainInput {
    host: String,
    owner: Option<String>,
    certificate_id: Option<String>,
}

async fn list(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let owner = (account.role != "admin").then_some(account.username.as_str());
    Ok(Json(json!(
        state.db.public_domains(owner).await.map_err(failure)?
    )))
}

async fn create(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<DomainInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let owner = input.owner.as_deref().unwrap_or(&account.username);
    if account.role != "admin" && owner != account.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "无权使用指定账号"));
    }
    let host = normalize_public_domain(&input.host).map_err(failure)?;
    let id = input.certificate_id.as_deref();
    let material = prepare_binding(&state, id, &host, owner).await?;
    let _guard = state.mapping_gate.write().await;
    let domain = state
        .db
        .create_public_domain(&host, owner, id, material.as_ref())
        .await
        .map_err(failure)?
        .ok_or(ApiError(
            StatusCode::CONFLICT,
            "SSL证书不存在、不可关联、账号不一致或证书材料已变化",
        ))?;
    state.domain_certificates_changed.send_replace(());
    state
        .history
        .operation(&account.username, &domain.host, "create", "public_domain");
    Ok(Json(json!(domain)))
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(host): Path<String>,
    Json(input): Json<DomainInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let previous = registered_domain(&state, &host).await?;
    if account.role != "admin" && previous.owner != account.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "无权修改该域名"));
    }
    let new_host = normalize_public_domain(&input.host).map_err(failure)?;
    let owner = input.owner.unwrap_or_else(|| previous.owner.clone());
    if account.role != "admin" && owner != account.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "无权转移到指定账号"));
    }
    let same = new_host == previous.host && owner == previous.owner;
    let material = if same && input.certificate_id == previous.certificate_id {
        None
    } else {
        prepare_binding(&state, input.certificate_id.as_deref(), &new_host, &owner).await?
    };
    let _guard = state.mapping_gate.write().await;
    let current = registered_domain(&state, &host).await?;
    if current.owner != previous.owner || current.certificate_id != previous.certificate_id {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "域名关联已变化，请刷新后重试",
        ));
    }
    if same {
        if input.certificate_id != previous.certificate_id {
            let changed = match input.certificate_id.as_deref() {
                Some(id) => state
                    .db
                    .bind_public_certificate_domain(
                        id,
                        &previous.host,
                        &previous.owner,
                        previous.certificate_id.as_deref(),
                        material.as_ref(),
                    )
                    .await
                    .map_err(failure)?,
                None => state
                    .db
                    .unbind_public_certificate_domain(
                        &previous.host,
                        &previous.owner,
                        previous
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
                    "证书不存在、账号不一致或域名已被占用",
                ));
            }
            state.domain_certificates_changed.send_replace(());
        }
        let domain = state
            .db
            .public_domain(&previous.host)
            .await
            .map_err(failure)?
            .ok_or(ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "读取更新后的域名失败",
            ))?;
        return Ok(Json(json!(domain)));
    }
    if previous.certificate.is_some()
        || state
            .db
            .public_domain_in_use(&previous.host)
            .await
            .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "请先移除域名关联的证书、路由和穿透入口",
        ));
    }
    if !state
        .db
        .update_public_domain(
            &previous,
            &new_host,
            &owner,
            input.certificate_id.as_deref(),
            material.as_ref(),
        )
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "域名记录已变化、账号不存在或续签正在执行",
        ));
    }
    state.domain_certificates_changed.send_replace(());
    state
        .history
        .operation(&account.username, &new_host, "update", "public_domain");
    let domain = state
        .db
        .public_domain(&new_host)
        .await
        .map_err(failure)?
        .ok_or(ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "读取更新后的域名失败",
        ))?;
    Ok(Json(json!(domain)))
}

async fn delete_certificate(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(host): Path<String>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.write().await;
    let domain = registered_domain(&state, &host).await?;
    if account.role != "admin" && domain.owner != account.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "无权删除该域名的证书"));
    }
    let paths: Vec<_> = if domain.certificate.is_some() {
        state
            .db
            .public_routes_for_host(&domain.host, PublicKind::Wss)
            .await
            .map_err(failure)?
            .iter()
            .map(|route| route.runtime_path())
            .collect()
    } else {
        Vec::new()
    };
    let deleted = state
        .db
        .delete_domain_certificate(&domain.host, &domain.owner)
        .await
        .map_err(failure)?;
    if deleted {
        state.domain_certificates_changed.send_replace(());
        state
            .stop_routes(&domain.owner, paths.iter().map(String::as_str))
            .await;
        state.history.operation(
            &account.username,
            &domain.host,
            "delete",
            "public_domain_certificate",
        );
    }
    Ok(Json(json!({"deleted": deleted})))
}

pub async fn registered_domain(state: &State, host: &str) -> Result<PublicDomain, ApiError> {
    state
        .db
        .public_domain(host)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "域名不存在"))
}
