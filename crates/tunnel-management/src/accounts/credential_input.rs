//! 接收控制台加密表单，使用一次性 P-256 密钥和 AES-256-GCM。

use crate::{
    ApiError, ClientIp, LoginIpBans, accounts,
    login_captcha::{LoginError, verify_ip},
    write_guard,
};
use axum::{
    Extension, Json, Router,
    body::{Bytes, to_bytes},
    extract::{DefaultBodyLimit, FromRequest, Request, State},
    http::{HeaderMap, StatusCode, Uri, header, request::Parts},
    routing::post,
};
use data_encoding::BASE64URL_NOPAD;
use ring::{aead, agreement, digest, hkdf, rand::SystemRandom};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;
use zeroize::Zeroizing;

const API_PREFIX: &str = "/api/v1";
const INFO: &[u8] = b"xigexb-console-credentials-v1";
const LIFETIME: Duration = Duration::from_secs(60);
const CAPACITY: usize = 4096;
const ANONYMOUS_CAPACITY: usize = 3840;
const PER_SOURCE_CAPACITY: usize = 32;
const ANONYMOUS_PER_SOURCE_CAPACITY: usize = 24;
const MAX_WIRE_BYTES: usize = 8192;
const MAX_CLEAR_BYTES: usize = 4096;

pub(crate) struct Challenges {
    state: Arc<tunnel_session::State>,
    pending: Mutex<Pending>,
}

#[derive(Default)]
struct Pending {
    entries: HashMap<Uuid, Challenge>,
    per_source: HashMap<IpAddr, usize>,
    next_prune: Option<Instant>,
}

struct Challenge {
    path: String,
    source: IpAddr,
    scope: digest::Digest,
    expires: Instant,
    private_key: agreement::EphemeralPrivateKey,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeRequest {
    path: String,
}

#[derive(Serialize)]
struct ChallengeResponse {
    id: Uuid,
    public_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Envelope {
    challenge_id: Uuid,
    public_key: String,
    nonce: String,
    ciphertext: String,
}

/// 请求体携带一次性加密信封，提取后交给处理器做业务授权和校验
pub(crate) struct CredentialJson<T>(pub(crate) T);
/// 轮换接口按输入类型接收普通或加密请求，布尔值表示是否使用加密信封
pub(crate) struct RotationJson<T>(pub(crate) T, pub(crate) bool);

pub(crate) type Password = Zeroizing<String>;

impl Challenges {
    pub(crate) fn new(state: Arc<tunnel_session::State>) -> Self {
        Self {
            state,
            pending: Mutex::default(),
        }
    }
}

impl Pending {
    fn prune(&mut self, now: Instant) {
        if self.next_prune.is_some_and(|deadline| deadline > now) {
            return;
        }
        self.entries.retain(|_, item| {
            let live = item.expires > now;
            if !live {
                release_source(&mut self.per_source, item.source);
            }
            live
        });
        self.next_prune = Some(now + Duration::from_secs(1));
    }
}

fn release_source(counts: &mut HashMap<IpAddr, usize>, source: IpAddr) {
    if let std::collections::hash_map::Entry::Occupied(mut entry) = counts.entry(source) {
        *entry.get_mut() -= 1;
        if *entry.get() == 0 {
            entry.remove();
        }
    }
}

pub(crate) fn router<S: Clone + Send + Sync + 'static>(challenges: Arc<Challenges>) -> Router<S> {
    Router::new()
        .route("/api/v1/credential-challenges", post(issue))
        .layer(DefaultBodyLimit::max(1024))
        .with_state(challenges)
}

fn accepts(path: &str) -> bool {
    let Ok(uri) = path.parse::<Uri>() else {
        return false;
    };
    if uri.scheme().is_some() || uri.authority().is_some() {
        return false;
    }
    match uri.path().split('/').collect::<Vec<_>>().as_slice() {
        [
            "",
            "login"
            | "password"
            | "two-factor"
            | "accounts"
            | "notification-channels"
            | "download-proxies"
            | "mqtt-relays",
        ] => uri.query().is_none(),
        ["", "two-factor", "setup" | "enable"] => uri.query().is_none(),
        ["", "accounts", username] => {
            (3..=40).contains(&username.len())
                && username.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'_')
                })
                && uri.query().is_none()
        }
        ["", "clients", id, "access" | "revoke" | "certificate"]
        | ["", "clients", id, "certificate", "recover"] => {
            Uuid::parse_str(id).is_ok() && uri.query().is_none()
        }
        ["", "system", "backup", "settings" | "test"] => uri.query().is_none(),
        ["", "system", "backup", "records", id, "restore"] => {
            Uuid::parse_str(id).is_ok() && uri.query().is_none()
        }
        ["", "download-proxies", "import"] => uri.query().is_none(),
        [
            "",
            "download-proxies" | "notification-channels" | "mqtt-relays",
            id,
        ] => Uuid::parse_str(id).is_ok() && uri.query().is_none(),
        _ => false,
    }
}

async fn issue(
    State(challenges): State<Arc<Challenges>>,
    Extension(ClientIp(source)): Extension<ClientIp>,
    Extension(bans): Extension<LoginIpBans>,
    headers: HeaderMap,
    Json(input): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, LoginError> {
    write_guard(&headers)?;
    if !accepts(&input.path) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "密码提交路径无效").into());
    }
    let (cap, source_cap) = if input.path == "/login" {
        verify_ip(&bans, source)?;
        (ANONYMOUS_CAPACITY, ANONYMOUS_PER_SOURCE_CAPACITY)
    } else {
        if input.path.starts_with("/system/backup/") {
            crate::role_permissions::admin_session(&challenges.state, &headers).await?;
        } else {
            accounts::session_account(&challenges.state, &headers).await?;
        }
        (CAPACITY, PER_SOURCE_CAPACITY)
    };
    let now = Instant::now();
    let mut pending = challenges.pending.lock().map_err(|_| unavailable())?;
    pending.prune(now);
    if pending.entries.len() >= cap
        || pending.per_source.get(&source).copied().unwrap_or_default() >= source_cap
    {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "密码提交请求过多，请稍后重试",
        )
        .into());
    }
    let private_key =
        agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &SystemRandom::new())
            .map_err(|_| unavailable())?;
    let public_key = private_key
        .compute_public_key()
        .map_err(|_| unavailable())?;
    let id = Uuid::new_v4();
    *pending.per_source.entry(source).or_default() += 1;
    pending.entries.insert(
        id,
        Challenge {
            path: input.path,
            source,
            scope: scope(&headers),
            expires: now + LIFETIME,
            private_key,
        },
    );
    Ok(Json(ChallengeResponse {
        id,
        public_key: BASE64URL_NOPAD.encode(public_key.as_ref()),
    }))
}

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for CredentialJson<T> {
    type Rejection = ApiError;

    async fn from_request(request: Request, _: &S) -> Result<Self, Self::Rejection> {
        let (parts, wire) = read_request(request).await?;
        let envelope: Envelope = serde_json::from_slice(&wire).map_err(|_| invalid())?;
        decrypt(&parts, envelope).map(Self)
    }
}

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for RotationJson<T> {
    type Rejection = ApiError;

    async fn from_request(request: Request, _: &S) -> Result<Self, Self::Rejection> {
        let (parts, wire) = read_request(request).await?;
        if let Ok(envelope) = serde_json::from_slice::<Envelope>(&wire) {
            return decrypt(&parts, envelope).map(|payload| Self(payload, true));
        }
        // 支持无密码请求的处理函数须检查加密标志，并拒绝明文密码。
        let payload = serde_json::from_slice(&wire).map_err(|_| invalid())?;
        Ok(Self(payload, false))
    }
}

async fn read_request(request: Request) -> Result<(Parts, Bytes), ApiError> {
    let (parts, body) = request.into_parts();
    write_guard(&parts.headers)?;
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next());
    if content_type != Some("application/json") {
        return Err(ApiError(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "密码提交须使用 JSON 密文",
        ));
    }
    let wire = to_bytes(body, MAX_WIRE_BYTES)
        .await
        .map_err(|_| invalid())?;
    Ok((parts, wire))
}

fn decrypt<T: DeserializeOwned>(parts: &Parts, envelope: Envelope) -> Result<T, ApiError> {
    decrypt_bounded(parts, envelope, MAX_CLEAR_BYTES)
}

/// 消费一次性挑战并校验来源、请求路径与会话，随后在明文字节上限内解析表单
pub(crate) fn decrypt_bounded<T: DeserializeOwned>(
    parts: &Parts,
    envelope: Envelope,
    max_clear_bytes: usize,
) -> Result<T, ApiError> {
    let path = parts
        .uri
        .path_and_query()
        .and_then(|path| path.as_str().strip_prefix(API_PREFIX))
        .filter(|path| accepts(path))
        .ok_or_else(invalid)?;
    let challenges = parts
        .extensions
        .get::<Arc<Challenges>>()
        .ok_or_else(unavailable)?;
    let source = parts
        .extensions
        .get::<ClientIp>()
        .ok_or_else(unavailable)?
        .0;
    let challenge = {
        let mut pending = challenges.pending.lock().map_err(|_| unavailable())?;
        let entry = pending
            .entries
            .get(&envelope.challenge_id)
            .ok_or_else(invalid)?;
        if entry.path != path
            || entry.source != source
            || entry.expires <= Instant::now()
            || !bool::from(subtle::ConstantTimeEq::ct_eq(
                entry.scope.as_ref(),
                scope(&parts.headers).as_ref(),
            ))
        {
            return Err(invalid());
        }
        // 从缓存原子取出密钥，确保并发提交只能解密一次。
        let entry = pending
            .entries
            .remove(&envelope.challenge_id)
            .ok_or_else(invalid)?;
        release_source(&mut pending.per_source, source);
        entry
    };
    let clear = open(challenge, envelope, max_clear_bytes)?;
    serde_json::from_slice(&clear).map_err(|_| invalid())
}

fn scope(headers: &HeaderMap) -> digest::Digest {
    digest::digest(
        &digest::SHA256,
        accounts::session(headers).unwrap_or_default().as_bytes(),
    )
}

fn open(
    challenge: Challenge,
    envelope: Envelope,
    max_clear_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, ApiError> {
    let peer = BASE64URL_NOPAD
        .decode(envelope.public_key.as_bytes())
        .map_err(|_| invalid())?;
    let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, peer);
    let nonce = BASE64URL_NOPAD
        .decode(envelope.nonce.as_bytes())
        .ok()
        .and_then(|bytes| aead::Nonce::try_assume_unique_for_key(&bytes).ok())
        .ok_or_else(invalid)?;
    let mut bytes = Zeroizing::new(
        BASE64URL_NOPAD
            .decode(envelope.ciphertext.as_bytes())
            .map_err(|_| invalid())?,
    );
    if bytes.len() > max_clear_bytes + aead::AES_256_GCM.tag_len() {
        return Err(invalid());
    }
    let id = envelope.challenge_id.to_string();
    let key = agreement::agree_ephemeral(challenge.private_key, &peer, |secret| {
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, id.as_bytes());
        let prk = salt.extract(secret);
        let info = [INFO];
        prk.expand(&info, &aead::AES_256_GCM)
            .map(|key| aead::LessSafeKey::new(aead::UnboundKey::from(key)))
    })
    .and_then(|key| key)
    .map_err(|_| invalid())?;
    let len = key
        .open_in_place(nonce, aead::Aad::from(challenge.path), &mut bytes)
        .map_err(|_| invalid())?
        .len();
    bytes.truncate(len);
    Ok(bytes)
}

pub(crate) fn invalid() -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, "密码密文无效或已过期，请重新提交")
}

fn unavailable() -> ApiError {
    ApiError(StatusCode::SERVICE_UNAVAILABLE, "密码加密暂不可用")
}
