//! 使用受信发行方的公钥验签，并将访问令牌约束到正式设备身份

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature;
use serde::Deserialize;
use std::{collections::HashMap, fs::File, io::Read, path::Path};
use uuid::Uuid;

const MAX_POLICY: u64 = 1024 * 1024;
const MAX_JWT: usize = 4096;
const MAX_LIFETIME: i64 = 3600;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    issuer: String,
    audience: String,
    subjects: HashMap<Uuid, String>,
    jwks: Jwks,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kid: String,
    kty: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    n: Option<String>,
    e: Option<String>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

enum SigningKey {
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    Ec(Vec<u8>),
}

pub(super) struct Verifier {
    issuer: String,
    audience: String,
    subjects: HashMap<Uuid, String>,
    keys: HashMap<String, SigningKey>,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: String,
    typ: String,
    crit: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: Audience,
    sub: String,
    iat: i64,
    exp: i64,
    nbf: Option<i64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    Single(String),
    Multiple(Vec<String>),
}

impl Verifier {
    pub(super) fn load(path: &Path) -> Result<Self> {
        let mut data = Vec::new();
        File::open(path)?
            .take(MAX_POLICY + 1)
            .read_to_end(&mut data)?;
        ensure!(data.len() as u64 <= MAX_POLICY, "OIDC 策略文件超过大小上限");
        let policy: Policy = serde_json::from_slice(&data).context("读取 OIDC 策略")?;
        let uri: hyper::Uri = policy.issuer.parse().context("OIDC 签发者 URL 无效")?;
        ensure!(
            uri.scheme_str() == Some("https")
                && uri
                    .authority()
                    .is_some_and(|value| !value.as_str().contains('@'))
                && uri.query().is_none(),
            "OIDC 签发者须为固定 HTTPS 地址"
        );
        ensure!(
            !policy.audience.is_empty()
                && !policy.subjects.is_empty()
                && policy.subjects.values().all(|subject| !subject.is_empty())
                && policy.jwks.keys.len() <= 32,
            "OIDC 受众、设备主体或签名密钥数量无效"
        );
        let mut keys = HashMap::new();
        for entry in policy.jwks.keys {
            if entry.usage.as_deref().is_some_and(|value| value != "sig") {
                continue;
            }
            let key = match (entry.kty.as_str(), entry.alg.as_deref()) {
                ("RSA", None | Some("RS256")) => SigningKey::Rsa {
                    modulus: decode_component(entry.n, 256..=1024)?,
                    exponent: decode_component(entry.e, 1..=5)?,
                },
                ("EC", None | Some("ES256")) if entry.crv.as_deref() == Some("P-256") => {
                    let mut point = vec![4];
                    point.extend(decode_component(entry.x, 32..=32)?);
                    point.extend(decode_component(entry.y, 32..=32)?);
                    SigningKey::Ec(point)
                }
                _ => continue,
            };
            ensure!(
                (1..=128).contains(&entry.kid.len()) && keys.insert(entry.kid, key).is_none(),
                "OIDC 密钥标识无效或重复"
            );
        }
        ensure!(!keys.is_empty(), "OIDC 策略没有可用的签名密钥");
        Ok(Self {
            issuer: policy.issuer,
            audience: policy.audience,
            subjects: policy.subjects,
            keys,
        })
    }

    pub(super) fn verify(&self, token: Option<&str>, device: &str) -> Result<i64> {
        let token = token.context("缺少 OIDC 访问令牌")?;
        ensure!(token.len() <= MAX_JWT, "OIDC 访问令牌超过上限");
        let (signed, signature) = token.rsplit_once('.').context("OIDC 签名缺失")?;
        let (header, claims) = signed.split_once('.').context("OIDC 声明缺失")?;
        let header: Header = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header)?)?;
        ensure!(
            header.typ.eq_ignore_ascii_case("at+jwt") && header.crit.is_none(),
            "OIDC 访问令牌类型无效"
        );
        let signature = URL_SAFE_NO_PAD.decode(signature)?;
        let key = self.keys.get(&header.kid).context("OIDC 签名密钥未知")?;
        match (header.alg.as_str(), key) {
            ("RS256", SigningKey::Rsa { modulus, exponent }) => signature::RsaPublicKeyComponents {
                n: modulus,
                e: exponent,
            }
            .verify(
                &signature::RSA_PKCS1_2048_8192_SHA256,
                signed.as_bytes(),
                &signature,
            ),
            ("ES256", SigningKey::Ec(point)) => {
                signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                    .verify(signed.as_bytes(), &signature)
            }
            _ => bail!("OIDC 签名算法与密钥不匹配"),
        }
        .map_err(|_| anyhow::anyhow!("OIDC 签名校验失败"))?;
        let claims: Claims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims)?)?;
        let audience_matches = match claims.aud {
            Audience::Single(value) => value == self.audience,
            Audience::Multiple(values) => values.iter().any(|value| value == &self.audience),
        };
        let now = tunnel_pki::now();
        ensure!(
            claims.iss == self.issuer
                && audience_matches
                && self.subjects.get(&Uuid::parse_str(device)?) == Some(&claims.sub)
                && claims.iat <= now.saturating_add(15)
                && claims.exp > now
                && claims.nbf.is_none_or(|start| start <= now)
                && (1..=MAX_LIFETIME).contains(&claims.exp.saturating_sub(claims.iat)),
            "OIDC 发行方、受众、设备主体或有效期不匹配"
        );
        Ok(claims.exp)
    }
}

fn decode_component(
    value: Option<String>,
    bounds: std::ops::RangeInclusive<usize>,
) -> Result<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(value.context("OIDC 签名公钥字段不完整")?)?;
    ensure!(bounds.contains(&bytes.len()), "OIDC 签名公钥字段长度无效");
    Ok(bytes)
}
