//! 在管理入口限制同一来源与账号的连续密码校验。

mod image;

use super::{
    ApiError, ClientIp, LoginIpBans, SecurityPolicy, client_ip::denied_response, write_guard,
};
use axum::{
    Extension, Json, Router,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use tunnel_session::State;
use uuid::Uuid;

const FAILURE_TTL: Duration = Duration::from_secs(15 * 60);
const CHALLENGE_TTL: Duration = Duration::from_secs(2 * 60);
const CLEANUP_INTERVAL: Duration = Duration::from_secs(30);
const ENTRY_LIMIT: usize = 32_768;
pub(super) const REQUIRED_MESSAGE: &str = "请输入图形验证码";

type AttemptKey = (IpAddr, String);

#[derive(Clone, Default)]
pub(super) struct LoginCaptcha(Arc<Mutex<Attempts>>);

#[derive(Default)]
struct Attempts {
    entries: HashMap<AttemptKey, Arc<AsyncMutex<LoginAttempt>>>,
    ip_failures: HashMap<IpAddr, IpFailures>,
    next_cleanup: Option<Instant>,
}

struct IpFailures {
    count: u8,
    expires: Instant,
    last_failed_at: u64,
}

#[derive(Serialize)]
pub(super) struct FailureSnapshot {
    pub ip: IpAddr,
    pub failures: u8,
    pub last_failed_at: u64,
    pub expires_at: u64,
}

pub(super) enum LoginError {
    Api(ApiError),
    Blocked,
}

impl From<ApiError> for LoginError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

impl IntoResponse for LoginError {
    fn into_response(self) -> Response {
        match self {
            Self::Api(error) => error.into_response(),
            Self::Blocked => denied_response(),
        }
    }
}

pub(super) struct LoginAttempt {
    failures: u8,
    expires: Instant,
    challenge: Option<Challenge>,
}

struct Challenge {
    id: Uuid,
    digits: [u8; image::DIGIT_COUNT],
    expires: Instant,
}

#[derive(Deserialize)]
pub(super) struct CaptchaAnswer {
    challenge_id: Uuid,
    answer: String,
}

#[derive(Deserialize)]
struct CaptchaRequest {
    username: String,
}

pub(super) fn router() -> Router<Arc<State>> {
    Router::new().route("/api/v1/login-captcha", post(challenge))
}

fn key(ip: IpAddr, username: &str) -> Result<AttemptKey, ApiError> {
    if username.is_empty() || username.len() > 96 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "账号名称无效"));
    }
    Ok((ip, username.trim_end_matches(' ').to_ascii_lowercase()))
}

fn busy() -> ApiError {
    ApiError(StatusCode::TOO_MANY_REQUESTS, "请稍后重试")
}

pub(super) fn verify_ip(bans: &LoginIpBans, ip: IpAddr) -> Result<(), LoginError> {
    if bans.locked_until(ip).is_some() {
        return Err(LoginError::Blocked);
    }
    Ok(())
}

async fn challenge(
    Extension(protection): Extension<LoginCaptcha>,
    Extension(bans): Extension<LoginIpBans>,
    Extension(policy): Extension<SecurityPolicy>,
    Extension(ClientIp(ip)): Extension<ClientIp>,
    headers: HeaderMap,
    Json(input): Json<CaptchaRequest>,
) -> Result<Json<Value>, LoginError> {
    write_guard(&headers)?;
    verify_ip(&bans, ip)?;
    let limit = policy.get().await?.captcha_after_failures;
    let key = key(ip, &input.username)?;
    let Some(mut attempt) = protection.lock_attempt(key, false)? else {
        return Ok(Json(json!({ "required": false })));
    };
    if !attempt.required(limit) {
        return Ok(Json(json!({ "required": false })));
    }
    let now = Instant::now();
    let challenge = Challenge {
        id: Uuid::new_v4(),
        digits: image::digits(),
        expires: now + CHALLENGE_TTL,
    };
    let rendered = image::data_url(&challenge.digits)?;
    let id = challenge.id;
    attempt.challenge = Some(challenge);
    Ok(Json(
        json!({ "required": true, "challenge_id": id, "image": rendered }),
    ))
}

impl LoginCaptcha {
    pub(super) fn ip_failed(&self, ip: IpAddr, limit: u8) -> Result<bool, ApiError> {
        let now = Instant::now();
        let mut attempts = self.0.lock().map_err(|_| busy())?;
        if attempts.ip_failures.len() >= ENTRY_LIMIT && !attempts.ip_failures.contains_key(&ip) {
            return Err(busy());
        }
        let failure = attempts.ip_failures.entry(ip).or_insert(IpFailures {
            count: 0,
            expires: now,
            last_failed_at: 0,
        });
        if failure.expires <= now {
            failure.count = 0;
        }
        failure.count = failure.count.saturating_add(1);
        failure.expires = now + FAILURE_TTL;
        failure.last_failed_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |value| value.as_secs());
        Ok(failure.count >= limit)
    }

    pub(super) fn failures(&self) -> Result<Vec<FailureSnapshot>, ApiError> {
        let now = Instant::now();
        let attempts = self.0.lock().map_err(|_| busy())?;
        Ok(attempts
            .ip_failures
            .iter()
            .filter(|(_, failure)| failure.expires > now)
            .map(|(&ip, failure)| FailureSnapshot {
                ip,
                failures: failure.count,
                last_failed_at: failure.last_failed_at,
                expires_at: failure.last_failed_at.saturating_add(FAILURE_TTL.as_secs()),
            })
            .collect())
    }

    pub(super) fn clear_attempts(&self, ip: Option<IpAddr>) -> Result<(), ApiError> {
        let mut attempts = self.0.lock().map_err(|_| busy())?;
        if let Some(ip) = ip {
            attempts.ip_failures.remove(&ip);
            attempts.entries.retain(|(source, _), _| *source != ip);
        } else {
            attempts.ip_failures.clear();
            attempts.entries.clear();
        }
        Ok(())
    }

    pub(super) fn clear_matching(&self, matches: impl Fn(IpAddr) -> bool) -> Result<(), ApiError> {
        let mut attempts = self.0.lock().map_err(|_| busy())?;
        attempts.ip_failures.retain(|&ip, _| !matches(ip));
        attempts.entries.retain(|(ip, _), _| !matches(*ip));
        Ok(())
    }

    pub(super) fn clear_ip(&self, ip: IpAddr) -> Result<(), ApiError> {
        self.0.lock().map_err(|_| busy())?.ip_failures.remove(&ip);
        Ok(())
    }

    pub(super) fn begin(
        &self,
        ip: IpAddr,
        username: &str,
    ) -> Result<OwnedMutexGuard<LoginAttempt>, ApiError> {
        self.lock_attempt(key(ip, username)?, true)?
            .ok_or_else(busy)
    }

    fn lock_attempt(
        &self,
        key: AttemptKey,
        create: bool,
    ) -> Result<Option<OwnedMutexGuard<LoginAttempt>>, ApiError> {
        let now = Instant::now();
        let mut attempts = self.0.lock().map_err(|_| busy())?;
        if attempts.next_cleanup.is_none_or(|next| now >= next) {
            // 活跃校验由其独占锁保留，清理后仍保持同键请求串行。
            attempts.entries.retain(|_, entry| {
                entry
                    .try_lock()
                    .map_or(true, |attempt| attempt.expires > now)
            });
            attempts
                .ip_failures
                .retain(|_, failure| failure.expires > now);
            attempts.next_cleanup = Some(now + CLEANUP_INTERVAL);
        }
        let entry = match attempts.entries.get(&key) {
            Some(entry) => Arc::clone(entry),
            None if !create => return Ok(None),
            None if attempts.entries.len() >= ENTRY_LIMIT => return Err(busy()),
            None => {
                let entry = Arc::new(AsyncMutex::new(LoginAttempt {
                    failures: 0,
                    expires: now + FAILURE_TTL,
                    challenge: None,
                }));
                attempts.entries.insert(key, Arc::clone(&entry));
                entry
            }
        };
        let mut attempt = entry.try_lock_owned().map_err(|_| busy())?;
        if attempt.expires <= now {
            attempt.clear();
            attempt.expires = now + FAILURE_TTL;
        }
        Ok(Some(attempt))
    }
}

impl LoginAttempt {
    fn required(&self, limit: u8) -> bool {
        self.failures >= limit
    }

    pub(super) fn verify(
        &mut self,
        input: Option<CaptchaAnswer>,
        limit: u8,
    ) -> Result<(), ApiError> {
        if !self.required(limit) {
            return Ok(());
        }
        if let (Some(input), Some(challenge)) = (input, self.challenge.as_ref())
            && input.challenge_id == challenge.id
            && let Some(challenge) = self.challenge.take()
            && challenge.expires > Instant::now()
            && challenge.digits.ct_eq(input.answer.as_bytes()).into()
        {
            return Ok(());
        }
        Err(ApiError(StatusCode::UNAUTHORIZED, REQUIRED_MESSAGE))
    }

    pub(super) fn failed(&mut self, limit: u8) -> ApiError {
        self.failures = self.failures.saturating_add(1);
        self.expires = Instant::now() + FAILURE_TTL;
        let message = if self.required(limit) {
            REQUIRED_MESSAGE
        } else {
            "账号或密码不正确"
        };
        ApiError(StatusCode::UNAUTHORIZED, message)
    }

    pub(super) fn clear(&mut self) {
        self.failures = 0;
        self.challenge = None;
        self.expires = Instant::now();
    }
}
