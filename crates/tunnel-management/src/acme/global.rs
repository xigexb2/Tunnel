//! 管理全局默认签发机构。EAB 只允许写入，签发任务按需解密。

use super::AcmeEab;
use crate::{Api, ApiError, auth, write_guard};
use anyhow::Context;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State as AppState, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::{AcmeAuthority, AcmeSettings};
use zeroize::Zeroizing;

pub(super) fn routes() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/acme-settings", get(read).put(save))
        .layer(DefaultBodyLimit::max(16 * 1024))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsInput {
    // 首次保存显式传 null，避免遗漏版本的请求被当作新建。
    #[serde(deserialize_with = "Option::deserialize")]
    revision: Option<i64>,
    authority: AcmeAuthority,
    #[serde(default, deserialize_with = "super::secrets::present")]
    eab: Option<Option<AcmeEab>>,
}

async fn read(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    auth(&state, &headers, Permission::Accounts).await?;
    let settings = state.db.acme_settings().await.map_err(internal)?;
    response(&settings)
}

async fn save(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    body: Result<Json<SettingsInput>, JsonRejection>,
) -> Api {
    write_guard(&headers)?;
    let actor = auth(&state, &headers, Permission::Accounts).await?;
    // 不向响应或日志复制原始反序列化错误，避免其中携带密钥。
    let Json(input) = body.map_err(|error| {
        if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError(error.status(), "签发机构配置过大")
        } else {
            ApiError(StatusCode::BAD_REQUEST, "签发机构配置格式无效")
        }
    })?;
    if input.revision.is_some_and(|revision| revision < 1) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "签发机构版本无效"));
    }
    input.authority.validate().map_err(|_| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "请检查签发机构、目录地址和申请超时",
        )
    })?;
    let current = state.db.acme_settings().await.map_err(internal)?;
    if current.revision != input.revision {
        return Err(conflict());
    }
    let sealed_eab = edit_eab(&state, current, &input.authority, input.eab)?;
    let saved = state
        .db
        .save_acme_settings(AcmeSettings {
            revision: input.revision,
            authority: input.authority,
            sealed_eab,
        })
        .await
        .map_err(internal)?
        .ok_or_else(conflict)?;
    state.history.operation(
        &actor.username,
        &saved.authority.issuer,
        "update",
        "acme_settings",
    );
    response(&saved)
}

fn edit_eab(
    state: &State,
    current: AcmeSettings,
    authority: &AcmeAuthority,
    change: Option<Option<AcmeEab>>,
) -> Result<String, ApiError> {
    let sealed = match change {
        // 即便是同一家机构，不同租户目录也不能复用原凭据。
        None if authority.issuer == current.authority.issuer
            && authority.directory_url == current.authority.directory_url =>
        {
            current.sealed_eab
        }
        None | Some(None) => String::new(),
        Some(Some(value)) => {
            if matches!(
                authority.issuer.as_str(),
                "letsencrypt" | "letsencrypt_staging"
            ) {
                return Err(ApiError(StatusCode::BAD_REQUEST, "该签发机构不支持 EAB"));
            }
            value
                .validate()
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "EAB 凭据格式无效"))?;
            let cipher = state.domain_key_cipher.as_ref().ok_or(ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "签发机构凭据保护密钥不可用",
            ))?;
            let json = Zeroizing::new(serde_json::to_string(&value).map_err(internal)?);
            cipher
                .seal_acme_global_secrets(authority, &json)
                .map_err(internal)?
        }
    };
    if authority.requires_eab() && sealed.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "请填写该签发机构要求的 EAB 凭据",
        ));
    }
    Ok(sealed)
}

/// 每次签发从同一个版本读取机构及 EAB。密文损坏时终止签发，避免误用默认机构。
pub(super) async fn resolve(state: &State) -> anyhow::Result<(AcmeAuthority, Option<AcmeEab>)> {
    let settings = state.db.acme_settings().await?;
    let eab = if settings.sealed_eab.is_empty() {
        None
    } else {
        let cipher = state
            .domain_key_cipher
            .as_ref()
            .context("缺少签发机构凭据保护密钥")?;
        let plaintext =
            cipher.open_acme_global_secrets(&settings.authority, &settings.sealed_eab)?;
        let value: AcmeEab = serde_json::from_str(&plaintext)
            .map_err(|_| anyhow::anyhow!("签发机构凭据格式无效"))?;
        value.validate()?;
        Some(value)
    };
    Ok((settings.authority, eab))
}

fn response(settings: &AcmeSettings) -> Api {
    Ok(Json(json!({
        "revision": settings.revision,
        "authority": settings.authority,
        "eab_configured": !settings.sealed_eab.is_empty(),
    })))
}

fn conflict() -> ApiError {
    ApiError(StatusCode::CONFLICT, "全局签发机构已变更，请刷新后重试")
}

fn internal(_: impl std::fmt::Display) -> ApiError {
    ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "读取或保存全局签发机构失败",
    )
}
