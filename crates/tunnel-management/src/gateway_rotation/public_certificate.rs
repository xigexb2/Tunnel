//! 读取和手动重载部署指定的公网证书材料。

use super::authorization::{Resource, RotationAuthorization, rotation_account};
use crate::credential_input::{CredentialJson, Password};
use crate::{Api, ApiError, failure};
use axum::{
    Extension, Json, Router,
    extract::State as AppState,
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_gateway::{CertificateReloadError, PublicEndpoints};
use tunnel_session::State;
use tunnel_storage::history::AuditRow;
use uuid::Uuid;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new().route("/api/v1/public-certificate", get(inspect).post(reload))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    expected_generation: Option<String>,
    password: Password,
    verification_code: String,
}

async fn inspect(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    headers: HeaderMap,
) -> Api {
    rotation_account(&state, &headers).await?;
    Ok(Json(view(&endpoints)))
}

async fn reload(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    Extension(authorization): Extension<RotationAuthorization>,
    headers: HeaderMap,
    CredentialJson(input): CredentialJson<Request>,
) -> Api {
    let account = rotation_account(&state, &headers).await?;
    let expected = input.expected_generation.as_deref();
    if expected.is_some_and(|value| {
        value.len() != 43
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    }) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "预期公网证书代次无效"));
    }
    authorization
        .verify(
            &state,
            &headers,
            &account,
            Resource::GatewayLeaf,
            input.password,
            &input.verification_code,
        )
        .await?;
    let runtime = endpoints
        .certificates()
        .ok_or(ApiError(StatusCode::CONFLICT, "尚未配置公网业务证书"))?;
    let mut event = AuditRow {
        happened_at: tunnel_pki::now(),
        id: Uuid::new_v4().to_string(),
        category: "rotation".to_owned(),
        owner: account.username,
        subject: "public_certificate".to_owned(),
        source_addr: String::new(),
        action: "reload".to_owned(),
        reason: "requested".to_owned(),
        generation: expected.unwrap_or_default().to_owned(),
        protocol_version: String::new(),
    };
    state
        .db
        .save_audit(std::slice::from_ref(&event))
        .await
        .map_err(failure)?;
    let result = runtime.refresh(expected).await;
    event.id = Uuid::new_v4().to_string();
    event.happened_at = tunnel_pki::now();
    event.reason = match &result {
        Ok(snapshot) => {
            event.generation = snapshot.generation.clone().unwrap_or_default();
            "loaded"
        }
        Err(CertificateReloadError::Stale) => "generation_changed",
        Err(CertificateReloadError::Busy) => "reload_busy",
        Err(CertificateReloadError::Read) => "source_unavailable",
        Err(CertificateReloadError::Invalid) => "candidate_invalid",
    }
    .to_owned();
    if let Err(error) = state.db.save_audit(&[event]).await {
        tracing::warn!(%error, "公网证书状态已确定，轮换结论审计未能写入");
    }
    match result {
        Ok(_) => Ok(Json(view(&endpoints))),
        Err(CertificateReloadError::Stale) => Err(ApiError(
            StatusCode::CONFLICT,
            "公网证书代次已变化，请刷新查看",
        )),
        Err(CertificateReloadError::Busy) => Err(ApiError(
            StatusCode::CONFLICT,
            "公网证书正在检查，请稍后重试",
        )),
        Err(CertificateReloadError::Read) => Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "部署配置的公网证书暂不可读",
        )),
        Err(CertificateReloadError::Invalid) => Err(ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "公网证书候选未通过验证",
        )),
    }
}

fn view(endpoints: &PublicEndpoints) -> serde_json::Value {
    json!({
        "https_configured": endpoints.https_terminate.is_some(),
        "http3_configured": endpoints.https_http3.is_some(),
        "certificate": endpoints.certificates().map(|runtime| runtime.snapshot()),
    })
}
