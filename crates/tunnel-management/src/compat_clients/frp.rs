//! FRP 入口的可管理设置与密钥变更

use super::{MAX_CERTIFICATE_PEM_BYTES, SecretUpdate, normalize_certificate, validate_material};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    ops::{Deref, RangeInclusive},
};
use zeroize::Zeroizing;

/// 由 FRP 监听器使用的当前设置
#[derive(Deserialize, Serialize)]
pub struct FrpSettings {
    pub revision: u64,
    #[serde(flatten)]
    pub options: FrpOptions,
    pub auth_token: Option<Zeroizing<String>>,
    pub auth_oidc_json: Option<Zeroizing<String>>,
    pub tls_cert_pem: Option<Zeroizing<String>>,
    pub tls_key_pem: Option<Zeroizing<String>>,
    pub tls_trusted_ca_pem: Option<Zeroizing<String>>,
    /// 运行时附加平台托管的 FRP 签发根，不与管理员导入的信任根混存。
    #[serde(skip)]
    pub managed_ca_pem: Option<String>,
}

/// 公开的 FRP 入口参数
#[derive(Deserialize, Serialize)]
pub struct FrpOptions {
    pub enabled: bool,
    /// 保留升级前的独立 TCP 入口，供旧客户端逐台过渡。
    #[serde(default = "super::legacy_tcp_listener")]
    pub legacy_tcp_listener: bool,
    pub control: SocketAddr,
    pub kcp: Option<SocketAddr>,
    pub quic: Option<SocketAddr>,
    pub wire_protocol: FrpWireProtocol,
    pub allow_port_groups: Vec<String>,
    pub allow_ports: Vec<String>,
    pub auth_oidc_subject: Option<String>,
    pub auth_heartbeats: bool,
    pub auth_new_work_conns: bool,
    pub tcp_mux: bool,
    pub heartbeat_timeout_secs: Option<u64>,
    pub tls_force: bool,
    pub http: Option<SocketAddr>,
    pub https: Option<SocketAddr>,
    pub tcpmux: Option<SocketAddr>,
    pub subdomain_host: Option<String>,
    pub tcpmux_passthrough: bool,
}

/// 接受指定版本或在连接时识别协议
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FrpWireProtocol {
    Auto,
    V1,
    V2,
}

#[derive(Deserialize)]
pub(super) struct FrpUpdate {
    pub(super) revision: u64,
    #[serde(flatten)]
    options: FrpOptions,
    #[serde(default)]
    auth_token: SecretUpdate<Zeroizing<String>>,
    #[serde(default)]
    auth_oidc_json: SecretUpdate<Zeroizing<String>>,
    #[serde(default)]
    tls_cert_pem: SecretUpdate<Zeroizing<String>>,
    #[serde(default)]
    tls_key_pem: SecretUpdate<Zeroizing<String>>,
    #[serde(default)]
    tls_trusted_ca_pem: SecretUpdate<Zeroizing<String>>,
}

impl Default for FrpSettings {
    fn default() -> Self {
        Self {
            revision: 0,
            options: FrpOptions {
                enabled: false,
                legacy_tcp_listener: false,
                control: SocketAddr::from(([0, 0, 0, 0], 9657)),
                kcp: None,
                quic: None,
                wire_protocol: FrpWireProtocol::Auto,
                allow_port_groups: Vec::new(),
                allow_ports: Vec::new(),
                auth_oidc_subject: None,
                auth_heartbeats: false,
                auth_new_work_conns: false,
                tcp_mux: true,
                heartbeat_timeout_secs: None,
                tls_force: false,
                http: None,
                https: None,
                tcpmux: None,
                subdomain_host: None,
                tcpmux_passthrough: false,
            },
            auth_token: None,
            auth_oidc_json: None,
            tls_cert_pem: None,
            tls_key_pem: None,
            tls_trusted_ca_pem: None,
            managed_ca_pem: None,
        }
    }
}

impl Deref for FrpSettings {
    type Target = FrpOptions;

    fn deref(&self) -> &Self::Target {
        &self.options
    }
}

impl FrpSettings {
    /// 将控制台指定的单个端口和闭区间转换为运行时授权范围
    pub fn port_ranges(&self) -> Result<Vec<RangeInclusive<u16>>> {
        self.allow_ports
            .iter()
            .map(|value| parse_port_range(value))
            .collect()
    }

    pub(super) fn validate(&self) -> Result<()> {
        for address in [
            Some(self.control),
            self.kcp,
            self.quic,
            self.http,
            self.https,
            self.tcpmux,
        ]
        .into_iter()
        .flatten()
        {
            ensure!(address.port() != 0, "FRP 入口端口须为 1 至 65535");
        }
        ensure!(
            self.allow_ports.len() <= 512
                && self.allow_port_groups.len() <= 512
                && self.allow_port_groups.iter().all(|id| text(id, 256))
                && self.allow_ports.iter().all(|range| range.len() <= 32),
            "FRP 允许端口或端口组格式无效"
        );
        self.port_ranges()?;
        ensure!(
            self.heartbeat_timeout_secs
                .is_none_or(|seconds| seconds <= 86_400),
            "FRP 心跳超时须为 0 至 86400 秒"
        );
        ensure!(
            self.subdomain_host
                .as_deref()
                .is_none_or(|host| text(host, 253)),
            "FRP 子域名后缀格式无效"
        );
        ensure!(
            self.auth_oidc_subject
                .as_deref()
                .is_none_or(|subject| text(subject, 1024)),
            "FRP OIDC 主体格式无效"
        );
        validate_material(&self.auth_token, 4 * 1024, "FRP Token 格式无效")?;
        validate_material(&self.auth_oidc_json, 256 * 1024, "FRP OIDC 策略长度无效")?;
        validate_material(
            &self.tls_cert_pem,
            MAX_CERTIFICATE_PEM_BYTES,
            "FRP TLS 证书链长度无效",
        )?;
        validate_material(&self.tls_key_pem, 64 * 1024, "FRP TLS 私钥长度无效")?;
        validate_material(
            &self.tls_trusted_ca_pem,
            MAX_CERTIFICATE_PEM_BYTES,
            "FRP TLS 客户端 CA 长度无效",
        )?;
        Ok(())
    }

    pub(super) fn normalize_public_material(&mut self) -> Result<()> {
        normalize_certificate(&mut self.tls_cert_pem)?;
        normalize_certificate(&mut self.tls_trusted_ca_pem)?;
        if let Some(policy) = &mut self.auth_oidc_json {
            normalize_oidc_keys(policy)?;
        }
        Ok(())
    }

    pub(super) fn view(&self) -> Result<Value> {
        #[derive(Serialize)]
        struct View<'a> {
            revision: u64,
            #[serde(flatten)]
            options: &'a FrpOptions,
            auth_token_configured: bool,
            auth_oidc_json_configured: bool,
            tls_cert_pem_configured: bool,
            tls_key_pem_configured: bool,
            tls_trusted_ca_pem_configured: bool,
        }
        Ok(serde_json::to_value(View {
            revision: self.revision,
            options: &self.options,
            auth_token_configured: self.auth_token.is_some(),
            auth_oidc_json_configured: self.auth_oidc_json.is_some(),
            tls_cert_pem_configured: self.tls_cert_pem.is_some(),
            tls_key_pem_configured: self.tls_key_pem.is_some(),
            tls_trusted_ca_pem_configured: self.tls_trusted_ca_pem.is_some(),
        })?)
    }

    pub(super) fn reveal(&self) -> Value {
        json!({
            "revision": self.revision,
            "auth_token": self.auth_token,
            "auth_oidc_json": self.auth_oidc_json,
            "tls_cert_pem": self.tls_cert_pem,
            "tls_trusted_ca_pem": self.tls_trusted_ca_pem,
        })
    }
}

impl FrpUpdate {
    pub(super) fn apply(self, current: FrpSettings, revision: u64) -> FrpSettings {
        FrpSettings {
            revision,
            options: self.options,
            auth_token: self.auth_token.apply(current.auth_token),
            auth_oidc_json: self.auth_oidc_json.apply(current.auth_oidc_json),
            tls_cert_pem: self.tls_cert_pem.apply(current.tls_cert_pem),
            tls_key_pem: self.tls_key_pem.apply(current.tls_key_pem),
            tls_trusted_ca_pem: self.tls_trusted_ca_pem.apply(current.tls_trusted_ca_pem),
            managed_ca_pem: None,
        }
    }
}

fn parse_port_range(value: &str) -> Result<RangeInclusive<u16>> {
    fn port(value: &str) -> Result<u16> {
        value
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| anyhow!("FRP 允许端口须为 1 至 65535"))
    }

    let (start, end) = value.split_once('-').unwrap_or((value, value));
    let (start, end) = (port(start)?, port(end)?);
    ensure!(start <= end, "FRP 起始端口不能大于结束端口");
    Ok(start..=end)
}

fn text(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

// 下发给客户端的信息只保留 FRP 验证器使用的公开 JWK 属性
fn normalize_oidc_keys(policy: &mut Zeroizing<String>) -> Result<()> {
    const PUBLIC_FIELDS: &[&str] = &[
        "kid", "kty", "alg", "use", "key_ops", "n", "e", "crv", "x", "y",
    ];
    let mut parsed: Value = serde_json::from_str(policy)?;
    let jwks = parsed
        .get_mut("jwks")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| anyhow!("FRP OIDC 策略缺少密钥集合"))?;
    let mut changed = jwks.len() != 1;
    jwks.retain(|name, _| name == "keys");
    let keys = jwks
        .get_mut("keys")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| anyhow!("FRP OIDC 策略缺少密钥列表"))?;
    for entry in keys {
        let key = entry
            .as_object_mut()
            .ok_or_else(|| anyhow!("FRP OIDC 公钥格式无效"))?;
        let fields = key.len();
        key.retain(|name, _| PUBLIC_FIELDS.contains(&name.as_str()));
        changed |= key.len() != fields;
    }
    if changed {
        *policy = Zeroizing::new(serde_json::to_string(&parsed)?);
    }
    Ok(())
}
