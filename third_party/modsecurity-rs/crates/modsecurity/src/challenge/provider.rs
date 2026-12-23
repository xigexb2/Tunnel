//! Challenge providers: a service whose widget, on the challenge page,
//! tells a person from a bot, and whose server then checks the widget's
//! answer (`siteverify`). Cloudflare Turnstile, hCaptcha and Google
//! reCAPTCHA (v2) check it the same way: a form POST of the site's secret,
//! the answer and the client's address, answered with JSON whose `success`
//! says whether the answer is good.
//!
//! A server asks the provider once per client. When the answer is good, it
//! gives the client a pass
//! ([`Transaction::issue_challenge_pass`](crate::Transaction::issue_challenge_pass)),
//! which `@verifyChallenge` then checks on each request without the
//! provider.
//!
//! The steps, for a connector:
//! 1. [`Answer::parse`] reads what the page posts: the challenge token the
//!    page was given (`CHALLENGE_TOKEN`) and the widget's answer.
//! 2. [`Transaction::verify_challenge_token`](crate::Transaction::verify_challenge_token)
//!    checks the token: only a client that was given a challenge page can
//!    make the server call the provider.
//! 3. [`Verifier::verify`] asks the provider. It waits for the provider's
//!    server, so a connector calls it off the thread that serves requests.
//! 4. [`Verdict::check`] says whether the answer is good for this site and
//!    this token.

use std::time::Duration;

use modsecurity_body::json::reader::{JsonValue, parse_tree};

use crate::utils::https_client::HttpsAgent;

/// A challenge provider whose `siteverify` the server knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    /// Cloudflare Turnstile.
    Turnstile,
    /// hCaptcha.
    HCaptcha,
    /// Google reCAPTCHA v2 (the checkbox and the invisible one).
    Recaptcha,
}

impl Provider {
    /// The provider called `name` (`turnstile`, `hcaptcha`, `recaptcha`).
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "turnstile" => Some(Provider::Turnstile),
            "hcaptcha" => Some(Provider::HCaptcha),
            "recaptcha" => Some(Provider::Recaptcha),
            _ => None,
        }
    }

    /// Its name, as [`Provider::from_name`] takes it (and the challenge
    /// page reads it).
    pub fn name(self) -> &'static str {
        match self {
            Provider::Turnstile => "turnstile",
            Provider::HCaptcha => "hcaptcha",
            Provider::Recaptcha => "recaptcha",
        }
    }

    /// Where its server checks an answer.
    pub fn verify_url(self) -> &'static str {
        match self {
            Provider::Turnstile => "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            Provider::HCaptcha => "https://api.hcaptcha.com/siteverify",
            Provider::Recaptcha => "https://www.google.com/recaptcha/api/siteverify",
        }
    }

    /// Whether its widget takes a value of the page that its server gives
    /// back with the verdict (Turnstile's `cData`): the answer is then
    /// bound to the challenge token of the page.
    pub fn echoes_data(self) -> bool {
        self == Provider::Turnstile
    }

    /// Whether `secret` is one of the secrets the provider publishes for
    /// tests. Its server then answers any answer of the test widget alike,
    /// for a site of its own (`example.com`, `dummy-key-pass`,
    /// `testkey.google.com`) and without the page's data: a verdict for a
    /// test secret says nothing about the site or the challenge.
    pub fn is_test_secret(self, secret: &[u8]) -> bool {
        let secrets: &[&[u8]] = match self {
            // Passes, fails, and "token already spent".
            Provider::Turnstile => &[
                b"1x0000000000000000000000000000000AA",
                b"2x0000000000000000000000000000000AA",
                b"3x0000000000000000000000000000000AA",
            ],
            Provider::HCaptcha => &[b"0x0000000000000000000000000000000000000000"],
            Provider::Recaptcha => &[b"6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe"],
        };
        secrets.contains(&secret)
    }
}

/// The longest token or answer [`Answer::parse`] takes, in bytes (a
/// Turnstile answer is up to 2048 characters).
const MAX_VALUE_LEN: usize = 4096;

/// What the challenge page posts once the widget is solved, as a form
/// (`application/x-www-form-urlencoded`): `token` is the challenge token
/// the page was given, `response` the widget's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub token: String,
    pub response: String,
}

impl Answer {
    /// Reads the form `body`. Each field must be there once, with a value
    /// of letters, digits, `.`, `-` and `_` (what the tokens and the
    /// answers of the providers are made of), of at most 4096 bytes.
    pub fn parse(body: &[u8]) -> Result<Answer, &'static str> {
        let (mut token, mut response) = (None, None);
        for field in body.split(|&b| b == b'&').filter(|f| !f.is_empty()) {
            let (name, value) = match field.iter().position(|&b| b == b'=') {
                Some(eq) => (&field[..eq], &field[eq + 1..]),
                None => (field, &[][..]),
            };
            let slot = match name {
                b"token" => &mut token,
                b"response" => &mut response,
                _ => continue,
            };
            if slot.is_some() {
                return Err("a field is given twice");
            }
            *slot = Some(form_value(value).ok_or("a value is not a token")?);
        }
        match (token, response) {
            (Some(token), Some(response)) => Ok(Answer { token, response }),
            _ => Err("the token or the answer is missing"),
        }
    }

    /// The value the widget was given to send back (Turnstile's `cData`,
    /// which takes letters, digits, `-` and `_`): the token, with `_` for
    /// its dots.
    pub fn echoed_data(&self) -> String {
        echoed_data(&self.token)
    }
}

/// The value of `token` that the page gives the widget as Turnstile's
/// `cData`: `_` for its dots.
pub fn echoed_data(token: &str) -> String {
    token.replace('.', "_")
}

/// A form value, percent-decoded, when it is a token: non-empty, at most
/// [`MAX_VALUE_LEN`] bytes of `[A-Za-z0-9._-]`.
fn form_value(value: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        let byte = match value[i] {
            b'%' => {
                let hex = value.get(i + 1..i + 3)?;
                i += 2;
                u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?
            }
            b => b,
        };
        out.push(byte);
        i += 1;
    }
    let is_token = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
    if out.is_empty() || out.len() > MAX_VALUE_LEN || !out.iter().all(is_token) {
        return None;
    }
    String::from_utf8(out).ok()
}

/// `value` percent-encoded for a form, all but the unreserved characters.
fn form_encode(value: &[u8], out: &mut String) {
    for &b in value {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
}

/// The form a `siteverify` takes: the site's secret, the widget's answer
/// and the client's address.
pub fn request_body(secret: &[u8], response: &str, remote_ip: &str) -> String {
    let mut body = String::from("secret=");
    form_encode(secret, &mut body);
    body.push_str("&response=");
    form_encode(response.as_bytes(), &mut body);
    body.push_str("&remoteip=");
    form_encode(remote_ip.as_bytes(), &mut body);
    body
}

/// What a provider's server said of an answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Verdict {
    /// Whether the answer is good.
    pub success: bool,
    /// The host of the page the widget was solved on.
    pub hostname: Option<String>,
    /// The value the page gave the widget (Turnstile's `cdata`).
    pub data: Option<String>,
    /// Why the answer is not good (`error-codes`): `timeout-or-duplicate`
    /// for an answer used before, ...
    pub error_codes: Vec<String>,
}

impl Verdict {
    /// Reads the JSON a `siteverify` answers.
    pub fn parse(body: &[u8]) -> Result<Verdict, String> {
        let json = parse_tree(body).map_err(|e| format!("the provider's answer is not JSON: {e}"))?;
        let text = |key: &str| match json.get(key) {
            Some(JsonValue::String(s)) => Some(String::from_utf8_lossy(s).into_owned()),
            _ => None,
        };
        let success = match json.get("success") {
            Some(JsonValue::Bool(success)) => *success,
            _ => return Err("the provider's answer has no `success`".to_string()),
        };
        let error_codes = match json.get("error-codes") {
            Some(JsonValue::Array(codes)) => codes
                .iter()
                .filter_map(|code| match code {
                    JsonValue::String(s) => Some(String::from_utf8_lossy(s).into_owned()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        Ok(Verdict { success, hostname: text("hostname"), data: text("cdata"), error_codes })
    }

    /// Whether the answer is good for a page of `host` (the request's
    /// `Host`; its port is not compared) and, when the provider echoes the
    /// page's data, for the token whose data is `data`. With
    /// `check_hostname` false the host is not compared (the test keys of
    /// the providers answer with a host of their own). The error says why
    /// not.
    pub fn check(&self, host: &str, data: Option<&str>, check_hostname: bool) -> Result<(), String> {
        if !self.success {
            return Err(if self.error_codes.is_empty() {
                "the provider refused the answer".to_string()
            } else {
                format!("the provider refused the answer: {}", self.error_codes.join(", "))
            });
        }
        if check_hostname {
            let host = host_without_port(host);
            match &self.hostname {
                Some(solved_on) if solved_on.eq_ignore_ascii_case(host) => {}
                Some(solved_on) => return Err(format!("the answer is for another site ({solved_on})")),
                None => return Err("the provider did not say for which site the answer is".to_string()),
            }
        }
        if let Some(data) = data
            && self.data.as_deref() != Some(data)
        {
            return Err("the answer is for another challenge".to_string());
        }
        Ok(())
    }
}

/// `host` without its port: `example.com` of `example.com:8443`, `::1` of
/// `[::1]:8443`.
fn host_without_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    }
}

/// The client of a provider's `siteverify`.
#[derive(Debug)]
pub struct Verifier {
    url: String,
    agent: HttpsAgent,
}

impl Verifier {
    /// A client of the `siteverify` at `url`, whose every call fails when
    /// it takes longer than `timeout`. It opens no connection until the
    /// first call, so one made before a server forks its workers shares no
    /// connection with them.
    pub fn new(url: &str, timeout: Duration) -> Self {
        Verifier { url: url.to_string(), agent: HttpsAgent::new(timeout) }
    }

    /// Asks the provider about `response`, the widget's answer for the
    /// client at `remote_ip`. It waits for the provider's server: call it
    /// off the thread that serves requests. An error is the provider not
    /// answering (or not with a verdict), not a bad answer, which is a
    /// [`Verdict`] without `success`.
    pub fn verify(&self, secret: &[u8], response: &str, remote_ip: &str) -> Result<Verdict, String> {
        let body = request_body(secret, response, remote_ip);
        let answer = self.agent.post_form(&self.url, body.as_bytes())?;
        Verdict::parse(&answer)
    }
}

#[cfg(test)]
mod tests;
