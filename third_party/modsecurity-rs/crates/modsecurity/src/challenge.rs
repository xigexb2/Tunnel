//! The JavaScript challenge: a token the server signs, a proof of work the
//! browser does on it, and the check of the result. Nothing is stored on
//! the server.
//!
//! - `CHALLENGE_TOKEN` is a new token for the client of the transaction:
//!   `1.<issued>.<difficulty>.<mac>`, where `issued` is the time in
//!   seconds since the epoch, `difficulty` the number of leading zero bits
//!   the proof of work needs, and `mac` the first 16 bytes of
//!   HMAC-SHA256(key, the other fields, the client's address and its
//!   `User-Agent`), in base64url.
//! - The browser finds a `nonce` (any text of digits and letters) for which
//!   SHA-256(`<token>.<nonce>`) starts with `difficulty` zero bits, and
//!   sends `<token>.<nonce>` back (in a cookie).
//! - `@verifyChallenge` matches such a value when the mac is right for the
//!   client of the transaction (under any of the keys), the token is not
//!   older than `SecChallengeLifetime`, and the work is done.
//! - A pass, `2.<issued>.<mac>`, is for a client that a challenge provider
//!   (Cloudflare Turnstile, hCaptcha, reCAPTCHA: [`provider`]) vouched for
//!   instead of a proof of work: the server that checked the provider's
//!   answer issues it ([`Transaction::issue_challenge_pass`]), and
//!   `@verifyChallenge` matches it, with the same key, client and lifetime.
//!
//! A solved token is a proof of work, a pass an interactive challenge
//! ([`Level`]): the `challenge` action can ask for either, and a pass
//! does for both.
//!
//! The address is the client's IPv4 address, or the /64 of its IPv6
//! address. A value copied to another client (another address or browser)
//! does not verify.

use std::net::IpAddr;
use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};

use crate::transaction::Transaction;

pub mod provider;

type HmacSha256 = hmac::Hmac<Sha256>;

/// The version of the token format, its first field.
const VERSION: &str = "1";
/// The version of a pass, its first field.
const PASS_VERSION: &str = "2";
/// The bytes of the mac kept in the token (128 bits).
const MAC_LEN: usize = 16;
/// The shortest key `SecChallengeKey` accepts, in bytes.
pub(crate) const MIN_KEY_LEN: usize = 32;
/// The most leading zero bits a token may ask for.
pub(crate) const MAX_DIFFICULTY: u8 = 32;
/// `SecChallengeDifficulty` when not set: about 260,000 hashes on
/// average, a fraction of a second in a browser.
pub(crate) const DEFAULT_DIFFICULTY: u8 = 18;
/// `SecChallengeLifetime` when not set, in seconds.
pub(crate) const DEFAULT_LIFETIME: u32 = 3600;
/// How far in the future a token's time may be (clocks of servers that
/// share a key differ a little), in seconds.
const CLOCK_SKEW: i64 = 60;
/// The longest nonce accepted.
const MAX_NONCE_LEN: usize = 64;

/// The keys of `SecChallengeKey`: the first signs the new tokens, each of
/// them verifies (a key that is being replaced is kept for a lifetime).
/// Each is kept as an HMAC with the key already hashed in, which each
/// token clones: two SHA-256 blocks less per token than from the key.
#[derive(Clone)]
pub struct ChallengeKeys {
    keys: Vec<HmacSha256>,
}

impl std::fmt::Debug for ChallengeKeys {
    // The keys are secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ChallengeKeys({} keys)", self.keys.len())
    }
}

impl ChallengeKeys {
    /// The keys `keys`, then `key`.
    pub(crate) fn with(keys: Option<&ChallengeKeys>, key: Vec<u8>) -> Self {
        let mut keys = keys.map_or_else(Vec::new, |k| k.keys.clone());
        keys.push(HmacSha256::new_from_slice(&key).expect("HMAC takes a key of any length"));
        ChallengeKeys { keys }
    }

    fn signing(&self) -> &HmacSha256 {
        &self.keys[0]
    }
}

/// The key used when no `SecChallengeKey` is given: random, made once per
/// process, when its first rule set is made ([`make_process_key`]). nginx
/// loads the rules before it starts its workers, so they share it, and it
/// lasts across reloads; a restart makes a new one (and every client is
/// challenged again).
static PROCESS_KEY: LazyLock<ChallengeKeys> = LazyLock::new(|| {
    let mut key = vec![0u8; MIN_KEY_LEN];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut key);
    ChallengeKeys::with(None, key)
});

/// Makes the process's own key now, if it is not made. A rule set calls
/// this when it is made, which is before a server starts the processes
/// that handle requests: made at the first request, each nginx worker
/// would have a key of its own, and a token solved for one would not
/// verify in another.
pub(crate) fn make_process_key() {
    LazyLock::force(&PROCESS_KEY);
}

/// What a token is bound to: the client's address (an IPv6 address by its
/// /64) and its `User-Agent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Client<'a> {
    pub address: &'a str,
    pub user_agent: &'a [u8],
}

impl Client<'_> {
    /// The bytes of the address the token is bound to.
    fn address_bytes(&self) -> Vec<u8> {
        match self.address.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => v4.octets().to_vec(),
            Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
                Some(v4) => v4.octets().to_vec(),
                None => v6.octets()[..8].to_vec(),
            },
            // Not an address (a connector that sets something else): as is.
            Err(_) => self.address.as_bytes().to_vec(),
        }
    }
}

/// The HMAC of `fields` under `key`, each field with its length first:
/// no two lists of fields give the same input.
fn mac_of(key: &HmacSha256, fields: &[&[u8]]) -> HmacSha256 {
    let mut mac = key.clone();
    for field in fields {
        mac.update(&(field.len() as u32).to_be_bytes());
        mac.update(field);
    }
    mac
}

/// The mac of a token, before it is cut to [`MAC_LEN`].
fn mac(key: &HmacSha256, issued: i64, difficulty: u8, client: &Client<'_>) -> HmacSha256 {
    let issued = issued.to_string();
    mac_of(key, &[VERSION.as_bytes(), issued.as_bytes(), &[difficulty], &client.address_bytes(), client.user_agent])
}

/// The mac of a pass, before it is cut to [`MAC_LEN`]. Its first field,
/// the version, keeps it from being the mac of a token.
fn pass_mac(key: &HmacSha256, issued: i64, client: &Client<'_>) -> HmacSha256 {
    let issued = issued.to_string();
    mac_of(key, &[PASS_VERSION.as_bytes(), issued.as_bytes(), &client.address_bytes(), client.user_agent])
}

/// A new token for `client`, issued at `now`.
pub(crate) fn issue(keys: &ChallengeKeys, now: i64, difficulty: u8, client: &Client<'_>) -> String {
    let mac = mac(keys.signing(), now, difficulty, client).finalize().into_bytes();
    format!("{VERSION}.{now}.{difficulty}.{}", URL_SAFE_NO_PAD.encode(&mac[..MAC_LEN]))
}

/// A new pass for `client`, issued at `now`.
pub(crate) fn issue_pass(keys: &ChallengeKeys, now: i64, client: &Client<'_>) -> String {
    let mac = pass_mac(keys.signing(), now, client).finalize().into_bytes();
    format!("{PASS_VERSION}.{now}.{}", URL_SAFE_NO_PAD.encode(&mac[..MAC_LEN]))
}

/// Why a value does not verify (for the debug log).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rejected {
    /// Not `<token>.<nonce>` with a token of this version, nor a pass.
    Malformed,
    /// The mac is wrong: another client, another key, or a changed token.
    Forged,
    /// Older than the lifetime, or issued in the future.
    Expired,
    /// The proof of work has fewer leading zero bits than the token asks.
    NoWork,
}

impl Rejected {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Rejected::Malformed => "not a solved challenge token",
            Rejected::Forged => "the token was not issued to this client",
            Rejected::Expired => "the token expired",
            Rejected::NoWork => "the proof of work is missing",
        }
    }
}

/// What a client did to pass a challenge, and what a `challenge` asks
/// for: an interactive challenge (a pass, from a challenge provider) does
/// for a proof of work too, not the other way round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// A proof of work: a solved token. Invisible to a person, and stops
    /// a client that runs no JavaScript.
    ProofOfWork,
    /// A challenge provider's widget: a pass.
    Interactive,
}

impl Level {
    /// Its name, in `challenge:<name>` and `TX:challenge_level`.
    pub fn name(self) -> &'static str {
        match self {
            Level::ProofOfWork => "pow",
            Level::Interactive => "interactive",
        }
    }

    /// The level `name` names (any case).
    pub fn from_name(name: &str) -> Option<Level> {
        [Level::ProofOfWork, Level::Interactive].into_iter().find(|level| level.name().eq_ignore_ascii_case(name))
    }
}

/// A token's fields: `1.<issued>.<difficulty>.<mac>`.
struct Token {
    issued: i64,
    difficulty: u8,
    mac: Vec<u8>,
}

/// The fields of the token `text`, written as [`issue`] writes them.
fn parse_token(text: &str) -> Result<Token, Rejected> {
    let mut fields = text.split('.');
    let (Some(VERSION), Some(issued), Some(difficulty), Some(mac), None) =
        (fields.next(), fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(Rejected::Malformed);
    };
    // The numbers as `issue` writes them, and nothing else: the mac is
    // computed on the value, not on the text.
    if !is_canonical_number(issued) || !is_canonical_number(difficulty) {
        return Err(Rejected::Malformed);
    }
    let issued: i64 = issued.parse().map_err(|_| Rejected::Malformed)?;
    let difficulty: u8 = difficulty.parse().map_err(|_| Rejected::Malformed)?;
    let mac = decode_mac(mac)?;
    if difficulty > MAX_DIFFICULTY {
        return Err(Rejected::Malformed);
    }
    Ok(Token { issued, difficulty, mac })
}

fn decode_mac(text: &str) -> Result<Vec<u8>, Rejected> {
    match URL_SAFE_NO_PAD.decode(text) {
        Ok(mac) if mac.len() == MAC_LEN => Ok(mac),
        _ => Err(Rejected::Malformed),
    }
}

/// Whether `claimed` is the mac `mac_under` computes under one of `keys`
/// (in constant time), and `issued` is not older than `lifetime` at `now`.
fn check_signed(
    keys: &ChallengeKeys,
    now: i64,
    lifetime: u32,
    issued: i64,
    claimed: &[u8],
    mac_under: impl Fn(&HmacSha256) -> HmacSha256,
) -> Result<(), Rejected> {
    if !keys.keys.iter().any(|key| mac_under(key).verify_truncated_left(claimed).is_ok()) {
        return Err(Rejected::Forged);
    }
    if issued > now.saturating_add(CLOCK_SKEW) || now.saturating_sub(issued) > i64::from(lifetime) {
        return Err(Rejected::Expired);
    }
    Ok(())
}

/// Checks `value` (`<token>.<nonce>`, or a pass) for `client` at `now`:
/// the level of the challenge it passed.
pub(crate) fn verify(
    keys: &ChallengeKeys,
    now: i64,
    lifetime: u32,
    client: &Client<'_>,
    value: &[u8],
) -> Result<Level, Rejected> {
    let text = std::str::from_utf8(value).map_err(|_| Rejected::Malformed)?;
    if let Some(pass) = text.strip_prefix(PASS_VERSION).and_then(|rest| rest.strip_prefix('.')) {
        return verify_pass(keys, now, lifetime, client, pass).map(|()| Level::Interactive);
    }
    let Some((token, nonce)) = text.rsplit_once('.') else {
        return Err(Rejected::Malformed);
    };
    if nonce.is_empty() || nonce.len() > MAX_NONCE_LEN || !nonce.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(Rejected::Malformed);
    }
    let token = parse_token(token)?;
    check_signed(keys, now, lifetime, token.issued, &token.mac, |key| {
        mac(key, token.issued, token.difficulty, client)
    })?;
    if leading_zero_bits(&Sha256::digest(value)) < u32::from(token.difficulty) {
        return Err(Rejected::NoWork);
    }
    Ok(Level::ProofOfWork)
}

/// Checks a pass, without its version: `<issued>.<mac>`.
fn verify_pass(keys: &ChallengeKeys, now: i64, lifetime: u32, client: &Client<'_>, pass: &str) -> Result<(), Rejected> {
    let Some((issued, mac_text)) = pass.split_once('.') else {
        return Err(Rejected::Malformed);
    };
    if !is_canonical_number(issued) {
        return Err(Rejected::Malformed);
    }
    let issued: i64 = issued.parse().map_err(|_| Rejected::Malformed)?;
    let claimed = decode_mac(mac_text)?;
    check_signed(keys, now, lifetime, issued, &claimed, |key| pass_mac(key, issued, client))
}

/// Checks a token as it was issued, not solved (`1.<issued>.<difficulty>.<mac>`),
/// for `client` at `now`: the page of a challenge provider sends it back
/// with the provider's answer.
pub(crate) fn verify_token(
    keys: &ChallengeKeys,
    now: i64,
    lifetime: u32,
    client: &Client<'_>,
    token: &[u8],
) -> Result<(), Rejected> {
    let text = std::str::from_utf8(token).map_err(|_| Rejected::Malformed)?;
    let token = parse_token(text)?;
    check_signed(keys, now, lifetime, token.issued, &token.mac, |key| mac(key, token.issued, token.difficulty, client))
}

/// Digits without a leading zero (but `0`).
fn is_canonical_number(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 19
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'))
}

/// The number of zero bits at the start of `hash`.
pub(crate) fn leading_zero_bits(hash: &[u8]) -> u32 {
    let mut bits = 0;
    for &byte in hash {
        if byte != 0 {
            return bits + byte.leading_zeros();
        }
        bits += 8;
    }
    bits
}

/// The client of `t`: `REMOTE_ADDR` and the first `User-Agent` header.
fn client_of<'t>(
    t: &'t Transaction<'_>,
    user_agent: &'t mut Vec<crate::variables::variable_value::VariableValue>,
) -> Client<'t> {
    t.vars.request_headers.resolve_key(b"user-agent", user_agent);
    Client { address: &t.http.client_ip_address, user_agent: user_agent.first().map_or(&[][..], |v| v.value()) }
}

/// The keys of the rules of `t`: `SecChallengeKey`, or the process's own.
fn keys_of<'a>(t: &'a Transaction<'_>) -> &'a ChallengeKeys {
    match &t.rules.properties.settings.challenge_keys {
        Some(keys) => keys,
        None => &PROCESS_KEY,
    }
}

/// `CHALLENGE_TOKEN`: a new token for the client of `t`.
pub(crate) fn token_for(t: &Transaction<'_>) -> String {
    let settings = &t.rules.properties.settings;
    let difficulty = settings.challenge_difficulty.unwrap_or(DEFAULT_DIFFICULTY);
    let mut user_agent = Vec::new();
    let client = client_of(t, &mut user_agent);
    issue(keys_of(t), crate::utils::system::now(), difficulty, &client)
}

/// `@verifyChallenge`: whether `value` is a token solved by the client of
/// `t`, or a pass issued to it, not expired: the level it passed.
pub(crate) fn verify_for(t: &Transaction<'_>, value: &[u8]) -> Result<Level, Rejected> {
    let mut user_agent = Vec::new();
    let client = client_of(t, &mut user_agent);
    verify(keys_of(t), crate::utils::system::now(), t.challenge_lifetime(), &client, value)
}

/// The cookie a client keeps its solved challenge or its pass in.
const PASS_COOKIE: &[u8] = b"msc_pass";

/// What the `challenge` action does with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Challenged {
    /// The client passed a challenge of the level asked for (or more): the
    /// request goes on.
    Passed,
    /// A page load without it: the challenge page, with this new token,
    /// for a challenge of this level.
    Page(String, Level),
    /// Anything else without it: denied.
    Denied,
}

/// The `challenge` action, asking for `asked` (the level the connector
/// offers when `None`), on the request of `t`: a client that passed a
/// challenge of that level or more (the cookie `msc_pass`, as
/// `@verifyChallenge` checks it) goes on; a page load (`GET` or `HEAD`
/// with `Sec-Fetch-Mode: navigate`, or an `Accept` with `text/html`) gets
/// the challenge page; anything else is denied, or goes on when
/// `TX:challenge_other_requests` is `pass` (a page cannot be shown to an
/// image, a script, a `fetch()` or a form `POST`).
pub(crate) fn challenge(t: &mut Transaction<'_>, asked: Option<Level>) -> Challenged {
    let level = level_of(t, asked);
    if lets_through(t, level) {
        Challenged::Passed
    } else if is_page_load(t) {
        crate::ms_dbg!(
            *t,
            4,
            "Challenge: a page load without a challenge passed: the challenge page ({})",
            level.name()
        );
        Challenged::Page(token_for(t), level)
    } else {
        crate::ms_dbg!(*t, 4, "Challenge: not a page load, without a challenge passed: denied");
        Challenged::Denied
    }
}

/// The level a `challenge` asking for `asked` asks for: without one, an
/// interactive challenge when the connector offers one, else a proof of
/// work. An interactive challenge the connector does not offer cannot be
/// passed: the server log says so (at most once a minute).
pub(crate) fn level_of(t: &Transaction<'_>, asked: Option<Level>) -> Level {
    let offered = if t.challenge.interactive_offered { Level::Interactive } else { Level::ProofOfWork };
    let level = asked.unwrap_or(offered);
    if level > offered {
        crate::ms_dbg!(*t, 1, "Challenge: an interactive challenge, and the connector offers none");
        t.ms.report_challenge_not_offered(t.log_cb_data.as_deref());
    }
    level
}

/// Whether a `challenge` asking for `level` lets the request of `t` go on:
/// the client passed a challenge of that level or more, or the request is
/// not a page load and `TX:challenge_other_requests` is `pass`.
pub(crate) fn lets_through(t: &mut Transaction<'_>, level: Level) -> bool {
    match passed(t) {
        Some(passed) if passed >= level => {
            crate::ms_dbg!(*t, 4, "Challenge: the client passed a challenge ({})", passed.name());
            return true;
        }
        Some(passed) => crate::ms_dbg!(
            *t,
            4,
            "Challenge: the client passed a challenge ({}), and this one asks for more ({})",
            passed.name(),
            level.name()
        ),
        None => {}
    }
    if !is_page_load(t) && t.collections.tx.get(b"challenge_other_requests").is_some_and(|v| v == b"pass") {
        crate::ms_dbg!(*t, 4, "Challenge: not a page load, and TX:challenge_other_requests is pass");
        return true;
    }
    false
}

/// The highest level of the challenges the client of `t` passed (a solved
/// token or a pass of its own in the cookie `msc_pass`, not expired), if
/// any. Checked once per transaction: every `challenge` of its rules asks.
fn passed(t: &mut Transaction<'_>) -> Option<Level> {
    if let Some(passed) = t.challenge.passed {
        return passed;
    }
    let mut cookies = Vec::new();
    t.vars.request_cookies.resolve_key(PASS_COOKIE, &mut cookies);
    let passed = cookies
        .iter()
        .filter_map(|cookie| match verify_for(t, cookie.value()) {
            Ok(level) => Some(level),
            Err(rejected) => {
                crate::ms_dbg!(*t, 4, "Challenge: the cookie msc_pass does not verify: {}", rejected.reason());
                None
            }
        })
        .max();
    t.challenge.passed = Some(passed);
    passed
}

/// Whether the request of `t` loads a page: `GET` or `HEAD`, by a browser
/// that navigates (`Sec-Fetch-Mode: navigate`) or that takes HTML
/// (`Accept` with `text/html`; a browser without `Sec-Fetch-*`).
fn is_page_load(t: &Transaction<'_>) -> bool {
    if !matches!(t.vars.request_method.value(), b"GET" | b"HEAD") {
        return false;
    }
    let mut values = Vec::new();
    t.vars.request_headers.resolve_key(b"sec-fetch-mode", &mut values);
    if values.iter().any(|v| v.value() == b"navigate") {
        return true;
    }
    values.clear();
    t.vars.request_headers.resolve_key(b"accept", &mut values);
    values.iter().any(|v| v.value().windows(b"text/html".len()).any(|w| w == b"text/html"))
}

/// The challenge of a transaction: what the connector offers, and what
/// the client passed.
#[derive(Debug, Default)]
pub(crate) struct ChallengeState {
    /// Whether the connector can show an interactive challenge (it has a
    /// challenge provider): [`Transaction::offer_interactive_challenge`].
    interactive_offered: bool,
    /// The highest level the client passed, once checked.
    passed: Option<Option<Level>>,
}

/// The challenge for connectors that let a challenge provider vouch for a
/// client (see [`provider`]).
impl Transaction<'_> {
    /// Whether `token` is a challenge token (`CHALLENGE_TOKEN`, as issued,
    /// not solved) of the client of this transaction, not older than
    /// `SecChallengeLifetime`: the page of a challenge provider sends it
    /// back with the provider's answer. The error says why not.
    ///
    /// The client is `REMOTE_ADDR` and the `User-Agent` header: call it
    /// once the request headers are processed.
    pub fn verify_challenge_token(&self, token: &[u8]) -> Result<(), &'static str> {
        let mut user_agent = Vec::new();
        let client = client_of(self, &mut user_agent);
        verify_token(keys_of(self), crate::utils::system::now(), self.challenge_lifetime(), &client, token).map_err(
            |rejected| match rejected {
                Rejected::Malformed => "not a challenge token",
                rejected => rejected.reason(),
            },
        )
    }

    /// A new pass for the client of this transaction: a value of the
    /// cookie `msc_pass` that `@verifyChallenge` matches for
    /// `SecChallengeLifetime`. For a client that a challenge provider
    /// vouched for; it costs the client no proof of work.
    pub fn issue_challenge_pass(&self) -> String {
        let mut user_agent = Vec::new();
        let client = client_of(self, &mut user_agent);
        issue_pass(keys_of(self), crate::utils::system::now(), &client)
    }

    /// Says that the connector can show an interactive challenge (a
    /// challenge provider's widget, whose answer it checks and then gives
    /// the client a pass with [`Self::issue_challenge_pass`]). A
    /// `challenge` action that names no level then asks for one, and
    /// `challenge:interactive` can be passed. Call it before the request
    /// headers are processed.
    pub fn offer_interactive_challenge(&mut self) {
        self.challenge.interactive_offered = true;
    }

    /// How long a solved challenge or a pass lasts, in seconds
    /// (`SecChallengeLifetime`).
    pub fn challenge_lifetime(&self) -> u32 {
        self.rules.properties.settings.challenge_lifetime.unwrap_or(DEFAULT_LIFETIME)
    }
}

/// Reads a `SecChallengeKey` file: its bytes without the line end, at
/// least [`MIN_KEY_LEN`] of them.
pub(crate) fn read_key(file: &str) -> Result<Vec<u8>, String> {
    let mut key = std::fs::read(file).map_err(|e| format!("Failed to read the challenge key {file}: {e}"))?;
    while key.last().is_some_and(|b| b.is_ascii_whitespace()) {
        key.pop();
    }
    if key.len() < MIN_KEY_LEN {
        return Err(format!(
            "The challenge key {file} is too short: {} bytes, at least {MIN_KEY_LEN} are needed \
             (`openssl rand -hex 32` makes one)",
            key.len()
        ));
    }
    Ok(key)
}

#[cfg(test)]
mod tests;
