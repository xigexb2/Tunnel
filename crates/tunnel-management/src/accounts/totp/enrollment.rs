//! 将双重验证绑定到管理会话，启停成功后淘汰账号的其他旧会话。
//!
//! 创建时间：2026-12-05T15:53:31+08:00
//! 版本：0.0.1
//! 作者：xigexb

use super::{
    SEED_BYTES, cipher, enabled, invalid_code, limit_attempts, match_counter, recovery,
    verified_counter,
};
use crate::{
    Api, ApiError,
    accounts::{auth, password::verify_login, session},
    credential_input::{CredentialJson, Password},
    failure, write_guard,
};
use axum::{
    Extension, Json, Router,
    extract::State as AppState,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use data_encoding::BASE32_NOPAD;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::Account;
use uuid::Uuid;
use zeroize::Zeroizing;

/// 单次绑定准备在当前会话内的有效期。
const SETUP_LIFETIME: Duration = Duration::from_secs(5 * 60);
/// 当前管理路由实例允许缓存的准备记录上限。
const SETUP_CAPACITY: usize = 1024;

#[derive(Default)]
struct Setups(Mutex<HashMap<String, Setup>>);

struct Setup {
    id: Uuid,
    revision: i64,
    expires: Instant,
    seed: Zeroizing<[u8; SEED_BYTES]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupInput {
    password: Password,
}

#[derive(Serialize)]
struct SetupResponse {
    setup_id: Uuid,
    secret: Zeroizing<String>,
    uri: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnableInput {
    setup_id: Uuid,
    code: Password,
}

#[derive(Serialize)]
struct EnableResponse {
    enabled: bool,
    recovery_codes: Vec<Zeroizing<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DisableInput {
    code: Password,
}

/// 注册账号自身的双重验证路由及有界准备记录缓存。
pub(crate) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/two-factor", get(status).delete(disable))
        .route("/api/v1/two-factor/setup", post(setup))
        .route("/api/v1/two-factor/enable", post(enable))
        .layer(Extension(Arc::new(Setups::default())))
}

/// 返回当前会话账号的绑定状态和剩余恢复码数量。
async fn status(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Profile).await?;
    let factor = state
        .db
        .account_totp(&account.username)
        .await
        .map_err(failure)?;
    let remaining = match &factor {
        Some(factor) => state
            .db
            .remaining_account_recovery_codes(&account.username, factor.generation)
            .await
            .map_err(failure)?,
        None => 0,
    };
    Ok(Json(
        json!({"enabled":factor.is_some(),"remaining_recovery_codes":remaining}),
    ))
}

/// 核验密码并生成当前会话专用的绑定准备记录。
///
/// # Cancel safety
///
/// 中断后密码计算仍会释放许可。已写入的准备记录可通过再次准备覆盖，或等其到期。
async fn setup(
    AppState(state): AppState<Arc<State>>,
    Extension(setups): Extension<Arc<Setups>>,
    headers: HeaderMap,
    CredentialJson(input): CredentialJson<SetupInput>,
) -> Result<Json<SetupResponse>, ApiError> {
    write_guard(&headers)?;
    let account = binding_account(&state, &headers).await?;
    ensure_unbound(&state, &account).await?;
    let permit = Arc::clone(&state.login_gate)
        .try_acquire_owned()
        .map_err(|_| busy())?;
    // 客户端中断后，由后台任务继续持有散列计算许可，直到核验结束。
    let revision = tokio::spawn(async move {
        let _permit = permit;
        if !verify_login(&account, input.password).await? {
            return Err(ApiError(StatusCode::FORBIDDEN, "当前密码不正确"));
        }
        Ok(account.revision)
    })
    .await
    .map_err(failure)??;

    let _guard = state.mapping_gate.read().await;
    // 密码核验期间允许账号管理写入，此处按当前会话修订号重新检查。
    let account = binding_account(&state, &headers).await?;
    if revision != account.revision {
        return Err(setup_expired());
    }
    cipher(&state)?;
    ensure_unbound(&state, &account).await?;
    let mut seed = Zeroizing::new([0; SEED_BYTES]);
    SystemRandom::new()
        .fill(seed.as_mut())
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "无法生成双重验证密钥"))?;
    let id = Uuid::new_v4();
    let secret = Zeroizing::new(BASE32_NOPAD.encode(seed.as_ref()));
    let label = utf8_percent_encode(&account.username, NON_ALPHANUMERIC);
    let uri = Zeroizing::new(format!(
        "otpauth://totp/Tunnel:{label}?secret={}&issuer=Tunnel&algorithm=SHA1&digits=6&period=30",
        secret.as_str()
    ));
    let now = Instant::now();
    let key = session_key(&headers)?;
    let mut pending = setups.0.lock().await;
    pending.retain(|_, item| item.expires > now);
    if pending.len() >= SETUP_CAPACITY && !pending.contains_key(&key) {
        return Err(busy());
    }
    pending.insert(
        key,
        Setup {
            id,
            revision,
            expires: now + SETUP_LIFETIME,
            seed,
        },
    );
    Ok(Json(SetupResponse {
        setup_id: id,
        secret,
        uri,
    }))
}

/// 验证当前会话的准备记录，原子保存绑定与恢复码哈希。
///
/// # Cancel safety
///
/// 请求中断后后台任务继续落库和清理会话。响应丢失时可读取当前绑定状态。
async fn enable(
    AppState(state): AppState<Arc<State>>,
    Extension(setups): Extension<Arc<Setups>>,
    headers: HeaderMap,
    CredentialJson(input): CredentialJson<EnableInput>,
) -> Result<Json<EnableResponse>, ApiError> {
    write_guard(&headers)?;
    // 落库与会话更新作为独立任务完成，避免客户端断开留下已提交但未清理的状态。
    tokio::spawn(async move {
        let _guard = state.mapping_gate.write().await;
        let account = binding_account(&state, &headers).await?;
        let key = session_key(&headers)?;
        let revision = next_revision(&account)?;
        limit_attempts(&state, &account.username).await?;
        let (generation, sealed, counter) = {
            let pending = setups.0.lock().await;
            let item = pending
                .get(&key)
                .filter(|item| {
                    item.id == input.setup_id
                        && item.revision == account.revision
                        && item.expires > Instant::now()
                })
                .ok_or_else(setup_expired)?;
            let counter =
                match_counter(item.seed.as_ref(), &input.code, -1)?.ok_or_else(invalid_code)?;
            let sealed = cipher(&state)?
                .seal_account_totp(&account.username, item.id, item.seed.as_ref())
                .map_err(failure)?;
            (item.id, sealed, counter)
        };
        let codes = recovery::generate()?;
        if !state
            .db
            .add_account_totp(
                &account.username,
                account.revision,
                generation,
                &sealed,
                counter,
                &codes.hashes,
            )
            .await
            .map_err(failure)?
        {
            return Err(setup_expired());
        }
        setups.0.lock().await.remove(&key);
        update_sessions(&state, &account.username, key, revision).await;
        state.history.operation(
            &account.username,
            &account.username,
            "enable_totp",
            "success",
        );
        Ok(Json(EnableResponse {
            enabled: true,
            recovery_codes: codes.display,
        }))
    })
    .await
    .map_err(failure)?
}

/// 以当前绑定的未消费动态码解绑，并更新当前会话的账号修订号。
///
/// # Cancel safety
///
/// 请求中断后后台任务仍完成解绑和会话清理，最终状态可通过查询确认。
async fn disable(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    CredentialJson(input): CredentialJson<DisableInput>,
) -> Api {
    write_guard(&headers)?;
    tokio::spawn(async move {
        let _guard = state.mapping_gate.write().await;
        let account = binding_account(&state, &headers).await?;
        let key = session_key(&headers)?;
        let revision = next_revision(&account)?;
        let factor = state
            .db
            .account_totp(&account.username)
            .await
            .map_err(failure)?
            .ok_or(ApiError(StatusCode::CONFLICT, "账号未启用双重验证"))?;
        let Some(counter) = verified_counter(&state, &account, &factor, &input.code).await? else {
            state.history.operation(
                &account.username,
                &account.username,
                "disable_totp",
                "invalid_totp",
            );
            return Err(invalid_code());
        };
        if !state
            .db
            .remove_account_totp(
                &account.username,
                account.revision,
                factor.generation,
                counter,
            )
            .await
            .map_err(failure)?
        {
            return Err(invalid_code());
        }
        update_sessions(&state, &account.username, key, revision).await;
        state.history.operation(
            &account.username,
            &account.username,
            "disable_totp",
            "success",
        );
        Ok(Json(json!({"enabled":false})))
    })
    .await
    .map_err(failure)?
}

/// 取得当前会话账号，并要求先完成首次登录改密。
async fn binding_account(state: &State, headers: &HeaderMap) -> Result<Account, ApiError> {
    let account = auth(state, headers, Permission::Profile).await?;
    if account.must_change {
        return Err(ApiError(StatusCode::FORBIDDEN, "请先完成首次登录改密"));
    }
    Ok(account)
}

/// 检查账号尚未绑定双重验证，已绑定时返回 409。
async fn ensure_unbound(state: &State, account: &Account) -> Result<(), ApiError> {
    if enabled(state, account).await? {
        Err(ApiError(StatusCode::CONFLICT, "账号已启用双重验证"))
    } else {
        Ok(())
    }
}

/// 计算当前会话 Cookie 的指纹，用于绑定准备记录和查找会话。
fn session_key(headers: &HeaderMap) -> Result<String, ApiError> {
    session(headers)
        .map(|key| tunnel_pki::fingerprint(key.as_bytes()))
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "请登录管理后台"))
}

/// 计算存储事务提交后的账号修订号，溢出时阻止本次状态变更。
fn next_revision(account: &Account) -> Result<i64, ApiError> {
    account
        .revision
        .checked_add(1)
        .ok_or_else(|| failure("管理账号修订号溢出"))
}

/// 保留当前仍有效的会话修订并移除账号的其他会话。
async fn update_sessions(state: &State, username: &str, key: String, revision: i64) {
    state.sessions.lock().await.retain(|session_key, session| {
        if session.username != username {
            return true;
        }
        if session_key != &key {
            return false;
        }
        session.revision = revision;
        // 绑定状态变化后，旧的证书下载验证窗口不能继续使用。
        session.certificate_download_until = None;
        true
    });
}

/// 构造校验许可或准备记录超限时的 429 响应。
fn busy() -> ApiError {
    ApiError(
        StatusCode::TOO_MANY_REQUESTS,
        "双重验证操作较多，请稍后重试",
    )
}

/// 构造准备记录不可用或账号绑定状态发生并发变化时的 409 响应。
fn setup_expired() -> ApiError {
    ApiError(StatusCode::CONFLICT, "绑定请求已失效，请重新配置")
}
