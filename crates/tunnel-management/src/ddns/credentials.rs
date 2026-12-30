//! 动态 DNS、SSL证书签发与域名续签共用的 DNS 服务商凭据。

use super::CredentialGate;
use crate::{
    Api, ApiError,
    acme::credentials_shared::{acme_credentials, acme_provider},
    auth, failure, write_guard,
};
use axum::{
    Extension, Json,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::DeviceKeyCipher;
use zeroize::Zeroizing;

type Fields = BTreeMap<String, Zeroizing<String>>;
const INVALID: ApiError = ApiError(StatusCode::BAD_REQUEST, "DNS 凭据字段与服务商要求不符");
const MISSING_ZONE: ApiError = ApiError(
    StatusCode::BAD_REQUEST,
    "动态 DNS 需要在 Route 53 凭据中填写 Hosted Zone ID",
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CredentialInput {
    credential_id: String,
    provider: String,
    credentials: Value,
    #[serde(default)]
    revision: String,
}

pub(super) async fn list_credentials(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    Ok(Json(json!(
        state
            .db
            .ddns_credentials(&account.username)
            .await
            .map_err(failure)?
    )))
}

fn valid_url(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|url| {
        url.scheme() == "https"
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
    })
}

/// 统一清理复制时带入的不可见字符，保证两种执行器拿到同一份凭据。
fn validate(provider: &str, raw: Value) -> Result<(Zeroizing<String>, bool), ApiError> {
    let mut fields: Fields = serde_json::from_value(raw).map_err(|_| INVALID)?;
    for value in fields.values_mut() {
        value.retain(|c| {
            !matches!(
                c,
                '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}'
            )
        });
        let trimmed = value.trim().to_owned();
        *value = Zeroizing::new(trimmed);
        if value.is_empty() || value.chars().any(char::is_control) {
            return Err(INVALID);
        }
    }
    for field in ["endpoint", "base_url"] {
        if fields.get(field).is_some_and(|value| !valid_url(value)) {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "请填写不含账号密码的 HTTPS 地址",
            ));
        }
    }
    let plaintext = Zeroizing::new(serde_json::to_string(&fields).map_err(|_| INVALID)?);
    match provider {
        "dnspod" => {
            if !fields.contains_key("id")
                || !fields.contains_key("token")
                || fields
                    .keys()
                    .any(|key| !matches!(key.as_str(), "id" | "token" | "base_url"))
            {
                return Err(INVALID);
            }
        }
        "custom_webhook" => {
            if !fields.contains_key("endpoint")
                || fields
                    .get("bearer_token")
                    .is_some_and(|value| value.len() > 4096)
                || fields
                    .keys()
                    .any(|key| !matches!(key.as_str(), "endpoint" | "bearer_token"))
            {
                return Err(INVALID);
            }
        }
        name if acme_provider(name).is_some() => {
            acme_credentials(name, &plaintext).map_err(|_| INVALID)?;
            if matches!(name, "ali_dns" | "route53")
                && fields
                    .get("access_key_id")
                    .is_some_and(|value| value.len() > 128)
            {
                return Err(INVALID);
            }
            if name == "route53"
                && (fields
                    .get("hosted_zone_id")
                    .is_some_and(|value| value.len() > 128)
                    || fields.get("region").is_some_and(|value| {
                        value.len() > 32
                            || !value
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    }))
            {
                return Err(INVALID);
            }
        }
        _ => return Err(ApiError(StatusCode::BAD_REQUEST, "不支持的 DNS 服务商")),
    }
    Ok((
        plaintext,
        provider == "route53" && !fields.contains_key("hosted_zone_id"),
    ))
}

pub(super) async fn save_credential(
    AppState(state): AppState<Arc<State>>,
    Extension(gate): Extension<CredentialGate>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    headers: HeaderMap,
    Json(input): Json<CredentialInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let credential_id = input.credential_id.trim();
    if !tunnel_ddns::valid_credential_id(credential_id) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "凭据编号限 1 至 96 个字符且最多 384 个 UTF-8 字节，不能包含控制字符、空白、路径分隔符或命令边界字符",
        ));
    }
    let provider = input.provider.to_ascii_lowercase();
    let (credentials, missing_zone) = validate(&provider, input.credentials)?;
    let sealed = cipher
        .seal_ddns_credentials(&account.username, credential_id, &credentials)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "DNS 凭据格式无效"))?;
    drop(credentials);
    let revision = if input.revision.is_empty() {
        0
    } else {
        input
            .revision
            .parse::<i64>()
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "DNS 凭据版本无效"))?
    };
    if !(0..i64::MAX).contains(&revision) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "DNS 凭据版本无效"));
    }
    // 更新和删除均以原样编号匹配，避免数据库排序规则忽略大小写而混用密文关联数据。
    let _guard = if revision > 0 {
        let guard = gate.0.write().await;
        ensure_exact_id(&state, &account.username, credential_id).await?;
        // Route 53 签发可自动发现区域，已被动态 DNS 引用时不能去掉托管区域。
        if missing_zone && referenced(&state, &account.username, credential_id).await? {
            return Err(MISSING_ZONE);
        }
        Some(guard)
    } else {
        None
    };
    let row = state
        .db
        .save_ddns_credential(
            &account.username,
            credential_id,
            &provider,
            &sealed,
            revision,
            tunnel_pki::now(),
        )
        .await
        .map_err(failure)?
        .ok_or(ApiError(
            StatusCode::CONFLICT,
            "DNS 凭据编号已存在或版本已变化，请刷新列表",
        ))?;
    state
        .history
        .operation(&account.username, credential_id, "save", "ddns_credential");
    Ok(Json(json!(row)))
}

async fn ensure_exact_id(state: &State, owner: &str, id: &str) -> Result<(), ApiError> {
    if !tunnel_ddns::valid_credential_id(id) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "DNS 凭据编号无效"));
    }
    let row = state.db.ddns_credential(owner, id).await.map_err(failure)?;
    if row.is_none_or(|row| row.credential_id != id) {
        return Err(ApiError(StatusCode::NOT_FOUND, "DNS 凭据不存在"));
    }
    Ok(())
}

async fn referenced(state: &State, owner: &str, id: &str) -> Result<bool, ApiError> {
    Ok(state
        .db
        .ddns_tasks(owner)
        .await
        .map_err(failure)?
        .iter()
        .any(|row| row.task.credential_id.as_deref() == Some(id)))
}

pub(super) async fn check_task(
    state: &State,
    cipher: &DeviceKeyCipher,
    owner: &str,
    id: &str,
    provider: &str,
) -> Result<(), ApiError> {
    let credential = state
        .db
        .ddns_credential(owner, id)
        .await
        .map_err(failure)?
        .filter(|item| item.credential_id == id && item.provider == provider)
        .ok_or(ApiError(
            StatusCode::BAD_REQUEST,
            "DNS 凭据不存在或服务商不匹配",
        ))?;
    if provider == "route53" {
        let value = cipher
            .open_ddns_credentials(owner, id, &credential.sealed)
            .map_err(|_| INVALID)?;
        let fields: Fields = serde_json::from_str(&value).map_err(|_| INVALID)?;
        if fields
            .get("hosted_zone_id")
            .is_none_or(|id| id.trim().is_empty())
        {
            return Err(MISSING_ZONE);
        }
    }
    Ok(())
}

pub(super) async fn delete_credential(
    Extension(gate): Extension<CredentialGate>,
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let _guard = gate.0.write().await;
    ensure_exact_id(&state, &account.username, &id).await?;
    if referenced(&state, &account.username, &id).await? {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "DNS 凭据仍被动态 DNS 任务引用，请先解除关联",
        ));
    }
    let deleted = state
        .db
        .delete_ddns_credential(&account.username, &id)
        .await
        .map_err(failure)?
        .ok_or(ApiError(
            StatusCode::CONFLICT,
            "DNS 凭据仍用于SSL证书签发或域名续签，请先解除关联",
        ))?;
    if !deleted {
        return Err(ApiError(StatusCode::NOT_FOUND, "DNS 凭据不存在"));
    }
    state
        .history
        .operation(&account.username, &id, "delete", "ddns_credential");
    Ok(Json(json!({"deleted": true})))
}
