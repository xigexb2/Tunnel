//! 使用部署固定的 OIDC 发行方、受众和签名公钥验证 FRP 访问令牌
//!
//! 创建时间：2026-12-11T21:19:00+08:00
//! 版本：0.0.1
//! 作者：xigexb

use anyhow::{Context, Result, ensure};
use aws_lc_rs::signature;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use std::{fs::File, io::Read, ops::RangeInclusive, path::Path};

/// 本地 OIDC 策略文件大小上限
const MAX_POLICY: u64 = 1024 * 1024;
/// 单个 FRP OIDC 令牌的最大字节数
const MAX_JWT: usize = 16 * 1024;
/// Go OIDC v3 验证 nbf 时使用的时钟偏差，单位秒
const NOT_BEFORE_LEEWAY: i64 = 300;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    issuer: String,
    audience: String,
    #[serde(default)]
    algorithms: Vec<Algorithm>,
    jwks: Jwks,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kid: Option<String>,
    kty: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
enum Algorithm {
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    ES512,
    EdDSA,
}

#[derive(Deserialize)]
struct Header {
    alg: Algorithm,
    kid: Option<String>,
    crit: Option<Vec<String>>,
    b64: Option<bool>,
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: Audience,
    sub: String,
    exp: f64,
    nbf: Option<f64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    Single(String),
    Multiple(Vec<String>),
}

enum PublicKey {
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    Unparsed(Vec<u8>),
}

struct SigningKey {
    kid: Option<String>,
    algorithm: Algorithm,
    public: PublicKey,
}

/// 固定一组可信密钥并返回已验证令牌中的主体
pub(super) struct Verifier {
    issuer: String,
    audience: String,
    keys: Vec<SigningKey>,
}

impl Verifier {
    /// 启动时载入本地策略及 JWKS，限制运行时可能尝试的密钥数量
    pub(super) fn load(path: &Path) -> Result<Self> {
        let mut data = Vec::new();
        File::open(path)
            .with_context(|| format!("打开 FRP OIDC 策略 {}", path.display()))?
            .take(MAX_POLICY + 1)
            .read_to_end(&mut data)?;
        ensure!(data.len() as u64 <= MAX_POLICY, "FRP OIDC 策略大小超限");
        let mut policy: Policy = serde_json::from_slice(&data).context("解析 FRP OIDC 策略")?;
        let issuer = url::Url::parse(&policy.issuer).context("FRP OIDC 发行方地址无效")?;
        ensure!(
            issuer.scheme() == "https"
                && issuer.has_host()
                && issuer.username().is_empty()
                && issuer.password().is_none()
                && issuer.query().is_none()
                && issuer.fragment().is_none(),
            "FRP OIDC 发行方须为固定 HTTPS 地址"
        );
        ensure!(
            !policy.audience.trim().is_empty() && policy.jwks.keys.len() <= 32,
            "FRP OIDC 受众或签名密钥数量无效"
        );
        if policy.algorithms.is_empty() {
            // Go OIDC 在发行方未声明支持算法时只接受 RS256
            policy.algorithms.push(Algorithm::RS256);
        }
        policy.algorithms.sort_unstable();
        policy.algorithms.dedup();

        let mut keys = Vec::new();
        for jwk in policy.jwks.keys {
            if jwk.usage.as_deref().is_some_and(|usage| usage != "sig")
                || jwk
                    .key_ops
                    .as_ref()
                    .is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
            {
                continue;
            }
            for &algorithm in &policy.algorithms {
                if let Some(key) = signing_key(&jwk, algorithm)? {
                    keys.push(key);
                }
            }
        }
        ensure!(!keys.is_empty(), "FRP OIDC 策略没有适用的签名密钥");
        Ok(Self {
            issuer: policy.issuer,
            audience: policy.audience,
            keys,
        })
    }

    /// 验证签名与 JWT 声明后返回主体，错误正文不携带 JWT 或未验证声明
    pub(super) fn verify(&self, token: &str) -> Result<String> {
        ensure!(
            (1..=MAX_JWT).contains(&token.len()),
            "FRP OIDC 令牌大小无效"
        );
        let (signed, signature) = token.rsplit_once('.').context("FRP OIDC 签名缺失")?;
        let (header, claims) = signed.split_once('.').context("FRP OIDC 声明缺失")?;
        let header: Header = decode_json(header)?;
        ensure!(
            header.crit.is_none() && header.b64 != Some(false),
            "FRP OIDC 签名扩展不受支持"
        );
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .context("FRP OIDC 签名格式无效")?;
        let key_id = header.kid.as_deref().filter(|value| !value.is_empty());
        ensure!(
            self.keys.iter().any(|key| key.algorithm == header.alg
                && key_id.is_none_or(|id| key.kid.as_deref() == Some(id))
                && key.verifies(signed.as_bytes(), &signature)),
            "FRP OIDC 签名校验失败"
        );
        let claims: Claims = decode_json(claims)?;
        let audience = match claims.aud {
            Audience::Single(value) => value == self.audience,
            Audience::Multiple(values) => values.contains(&self.audience),
        };
        let now = tunnel_pki::now();
        let issuer = claims.iss == self.issuer
            || (self.issuer == "https://accounts.google.com"
                && claims.iss == "accounts.google.com");
        ensure!(
            issuer
                && audience
                && !claims.sub.is_empty()
                && claims.exp.trunc() > now as f64
                && claims.exp < i64::MAX as f64
                && claims
                    .nbf
                    .is_none_or(|start| start.trunc() <= (now + NOT_BEFORE_LEEWAY) as f64),
            "FRP OIDC 发行方、受众、主体或有效期校验失败"
        );
        Ok(claims.sub)
    }
}

impl Algorithm {
    /// 返回 JWA 使用的区分大小写的算法名
    fn name(self) -> &'static str {
        match self {
            Self::RS256 => "RS256",
            Self::RS384 => "RS384",
            Self::RS512 => "RS512",
            Self::PS256 => "PS256",
            Self::PS384 => "PS384",
            Self::PS512 => "PS512",
            Self::ES256 => "ES256",
            Self::ES384 => "ES384",
            Self::ES512 => "ES512",
            Self::EdDSA => "EdDSA",
        }
    }
}

impl SigningKey {
    /// 使用已加载密钥对应的算法验证原始签名输入
    fn verifies(&self, signed: &[u8], signature_bytes: &[u8]) -> bool {
        use signature as sig;
        match (&self.public, self.algorithm) {
            (PublicKey::Rsa { modulus, exponent }, algorithm) => {
                let params = match algorithm {
                    Algorithm::RS256 => &sig::RSA_PKCS1_2048_8192_SHA256,
                    Algorithm::RS384 => &sig::RSA_PKCS1_2048_8192_SHA384,
                    Algorithm::RS512 => &sig::RSA_PKCS1_2048_8192_SHA512,
                    Algorithm::PS256 => &sig::RSA_PSS_2048_8192_SHA256,
                    Algorithm::PS384 => &sig::RSA_PSS_2048_8192_SHA384,
                    Algorithm::PS512 => &sig::RSA_PSS_2048_8192_SHA512,
                    _ => return false,
                };
                sig::RsaPublicKeyComponents {
                    n: modulus,
                    e: exponent,
                }
                .verify(params, signed, signature_bytes)
                .is_ok()
            }
            (PublicKey::Unparsed(key), algorithm) => {
                let params: &dyn sig::VerificationAlgorithm = match algorithm {
                    Algorithm::ES256 => &sig::ECDSA_P256_SHA256_FIXED,
                    Algorithm::ES384 => &sig::ECDSA_P384_SHA384_FIXED,
                    Algorithm::ES512 => &sig::ECDSA_P521_SHA512_FIXED,
                    Algorithm::EdDSA => &sig::ED25519,
                    _ => return false,
                };
                sig::UnparsedPublicKey::new(params, key)
                    .verify(signed, signature_bytes)
                    .is_ok()
            }
        }
    }
}

/// 只为配置允许且与 JWK 类型和用途匹配的算法准备签名密钥
fn signing_key(jwk: &Jwk, algorithm: Algorithm) -> Result<Option<SigningKey>> {
    if jwk
        .alg
        .as_deref()
        .is_some_and(|value| value != algorithm.name())
    {
        return Ok(None);
    }
    let public = match (jwk.kty.as_str(), jwk.crv.as_deref(), algorithm) {
        (
            "RSA",
            _,
            Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512,
        ) => PublicKey::Rsa {
            modulus: decode_component(jwk.n.as_deref(), 256..=1024)?,
            exponent: decode_component(jwk.e.as_deref(), 1..=5)?,
        },
        ("EC", Some("P-256"), Algorithm::ES256) => ec_point(jwk, 32)?,
        ("EC", Some("P-384"), Algorithm::ES384) => ec_point(jwk, 48)?,
        ("EC", Some("P-521"), Algorithm::ES512) => ec_point(jwk, 66)?,
        ("OKP", Some("Ed25519"), Algorithm::EdDSA) => {
            PublicKey::Unparsed(decode_component(jwk.x.as_deref(), 32..=32)?)
        }
        _ => return Ok(None),
    };
    ensure!(
        jwk.kid.as_ref().is_none_or(|kid| kid.len() <= 128),
        "FRP OIDC 密钥标识过长"
    );
    Ok(Some(SigningKey {
        kid: jwk.kid.clone(),
        algorithm,
        public,
    }))
}

/// 组装 AWS-LC 验签需要的 SEC1 非压缩公钥
fn ec_point(jwk: &Jwk, length: usize) -> Result<PublicKey> {
    let mut public = vec![4];
    public.extend(decode_component(jwk.x.as_deref(), length..=length)?);
    public.extend(decode_component(jwk.y.as_deref(), length..=length)?);
    Ok(PublicKey::Unparsed(public))
}

/// 解码 JWK 公钥组件并验证其算法要求的字节长度
fn decode_component(value: Option<&str>, bounds: RangeInclusive<usize>) -> Result<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(value.context("FRP OIDC 公钥字段缺失")?)?;
    ensure!(bounds.contains(&bytes.len()), "FRP OIDC 公钥字段长度无效");
    Ok(bytes)
}

/// 解码 JWT 字段，不把可能含敏感内容的序列化错误带到日志
fn decode_json<T: serde::de::DeserializeOwned>(value: &str) -> Result<T> {
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .context("FRP OIDC 字段编码无效")?;
    serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("FRP OIDC 字段格式无效"))
}
