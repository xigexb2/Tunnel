//! 按来源 IP 统计连续登录凭据错误，并为当前账号签发一次性图形验证码。

mod image;

use super::{
    ApiError, ClientIp, LoginIpBans, SecurityPolicy, client_ip::denied_response, write_guard,
};
use axum::{
    Extension, Json, Router,
    extract::DefaultBodyLimit,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use tunnel_session::State;
use uuid::Uuid;

const FAILURE_TTL: Duration = Duration::from_secs(15 * 60);
const CHALLENGE_TTL: Duration = Duration::from_secs(2 * 60);
const CLEANUP_INTERVAL: Duration = Duration::from_secs(30);
const ENTRY_LIMIT: usize = 32_768;
const CHALLENGES_PER_IP: usize = 8;
static IMAGE_WORKERS: Semaphore = Semaphore::const_new(4);
pub(super) const REQUIRED_MESSAGE: &str = "请输入图形验证码";
pub(super) const TWO_FACTOR_MESSAGE: &str = "请输入身份验证器的动态验证码";

#[derive(Clone, Default)]
pub(super) struct LoginCaptcha(Arc<Mutex<Attempts>>);

#[derive(Default)]
struct Attempts {
    entries: HashMap<IpAddr, LoginAttempt>,
    next_cleanup: Option<Instant>,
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
    InvalidCredential(ApiError),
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
            Self::Api(error) | Self::InvalidCredential(error) => error.into_response(),
            Self::Blocked => denied_response(),
        }
    }
}

struct LoginAttempt {
    failures: u8,
    expires: Instant,
    last_failed_at: u64,
    challenges: VecDeque<Challenge>,
}

struct Challenge {
    id: Uuid,
    username: String,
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
    Router::new()
        .route("/api/v1/login-captcha", post(challenge))
        .layer(DefaultBodyLimit::max(1024))
}

pub(super) fn validate_username(username: &str) -> Result<(), ApiError> {
    if username.is_empty() || username.len() > 96 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "账号名称无效"));
    }
    Ok(())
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
    validate_username(&input.username)?;
    let limit = policy.get().await?.captcha_after_failures;
    if !protection.required(ip, limit)? {
        return Ok(Json(json!({ "required": false })));
    }
    let slot = IMAGE_WORKERS.try_acquire().map_err(|_| busy())?;
    let (rendered, challenge) = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let digits = image::digits()?;
        let rendered = image::data_url(&digits)?;
        Ok::<_, ApiError>((
            rendered,
            Challenge {
                id: Uuid::new_v4(),
                username: input.username,
                digits,
                expires: Instant::now() + CHALLENGE_TTL,
            },
        ))
    })
    .await
    .map_err(crate::failure)??;
    let id = challenge.id;
    if !protection.set_challenge(ip, limit, challenge)? {
        return Ok(Json(json!({ "required": false })));
    }
    Ok(Json(
        json!({ "required": true, "challenge_id": id, "image": rendered }),
    ))
}

impl LoginCaptcha {
    pub(super) fn verify(
        &self,
        ip: IpAddr,
        username: &str,
        input: Option<CaptchaAnswer>,
        limit: u8,
    ) -> Result<(), ApiError> {
        let now = Instant::now();
        let mut attempts = self.0.lock().map_err(|_| busy())?;
        attempts.prune(now);
        let Some(attempt) = attempts.entries.get_mut(&ip) else {
            return if attempts.entries.len() >= ENTRY_LIMIT {
                Err(busy())
            } else {
                Ok(())
            };
        };
        if !attempt.required(limit, now) {
            return Ok(());
        }
        if let Some(input) = input
            && let Some(index) = attempt.challenges.iter().position(|challenge| {
                input.challenge_id == challenge.id && username == challenge.username
            })
            && let Some(challenge) = attempt.challenges.remove(index)
            && challenge.expires > now
            && challenge.digits.ct_eq(input.answer.as_bytes()).into()
        {
            return Ok(());
        }
        Err(captcha_required())
    }

    pub(super) fn failed(&self, ip: IpAddr) -> Result<u8, ApiError> {
        let now = Instant::now();
        let mut attempts = self.0.lock().map_err(|_| busy())?;
        if attempts.entries.len() >= ENTRY_LIMIT && !attempts.entries.contains_key(&ip) {
            return Err(busy());
        }
        let attempt = attempts.entries.entry(ip).or_insert(LoginAttempt {
            failures: 0,
            expires: now,
            last_failed_at: 0,
            challenges: VecDeque::new(),
        });
        if attempt.expires <= now {
            attempt.failures = 0;
            attempt.challenges.clear();
        }
        attempt.failures = attempt.failures.saturating_add(1);
        attempt.expires = now + FAILURE_TTL;
        attempt.last_failed_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |value| value.as_secs());
        Ok(attempt.failures)
    }

    pub(super) fn failures(&self) -> Result<Vec<FailureSnapshot>, ApiError> {
        let now = Instant::now();
        let attempts = self.0.lock().map_err(|_| busy())?;
        Ok(attempts
            .entries
            .iter()
            .filter(|(_, failure)| failure.expires > now)
            .map(|(&ip, failure)| FailureSnapshot {
                ip,
                failures: failure.failures,
                last_failed_at: failure.last_failed_at,
                expires_at: failure.last_failed_at.saturating_add(FAILURE_TTL.as_secs()),
            })
            .collect())
    }

    pub(super) fn clear_attempts(&self, ip: Option<IpAddr>) -> Result<(), ApiError> {
        let mut attempts = self.0.lock().map_err(|_| busy())?;
        if let Some(ip) = ip {
            attempts.entries.remove(&ip);
        } else {
            attempts.entries.clear();
        }
        Ok(())
    }

    pub(super) fn clear_matching(&self, matches: impl Fn(IpAddr) -> bool) -> Result<(), ApiError> {
        let mut attempts = self.0.lock().map_err(|_| busy())?;
        attempts.entries.retain(|&ip, _| !matches(ip));
        Ok(())
    }

    fn required(&self, ip: IpAddr, limit: u8) -> Result<bool, ApiError> {
        let now = Instant::now();
        let attempts = self.0.lock().map_err(|_| busy())?;
        Ok(attempts
            .entries
            .get(&ip)
            .is_some_and(|attempt| attempt.required(limit, now)))
    }

    fn set_challenge(&self, ip: IpAddr, limit: u8, challenge: Challenge) -> Result<bool, ApiError> {
        let now = Instant::now();
        let mut attempts = self.0.lock().map_err(|_| busy())?;
        if let Some(attempt) = attempts.entries.get_mut(&ip)
            && attempt.required(limit, now)
        {
            // 同一 NAT 下的不同账号可以并行获取验证码，每个账号只保留最新一张。
            attempt
                .challenges
                .retain(|item| item.expires > now && item.username != challenge.username);
            if attempt.challenges.len() == CHALLENGES_PER_IP {
                attempt.challenges.pop_front();
            }
            attempt.challenges.push_back(challenge);
            return Ok(true);
        }
        Ok(false)
    }
}

impl Attempts {
    fn prune(&mut self, now: Instant) {
        if self.next_cleanup.is_none_or(|next| now >= next) {
            self.entries.retain(|_, attempt| attempt.expires > now);
            self.next_cleanup = Some(now + CLEANUP_INTERVAL);
        }
    }
}

impl LoginAttempt {
    fn required(&self, limit: u8, now: Instant) -> bool {
        self.expires > now && self.failures >= limit
    }
}

pub(super) fn captcha_required() -> ApiError {
    ApiError(StatusCode::UNAUTHORIZED, REQUIRED_MESSAGE)
}

pub(super) fn two_factor_required() -> ApiError {
    ApiError(StatusCode::UNAUTHORIZED, TWO_FACTOR_MESSAGE)
}
