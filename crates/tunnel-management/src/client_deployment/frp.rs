//! 生成官方 frpc 可直接读取的实例配置及网关信任文件。
//!
//! author: xigexb
//! data: 2026-12-12T13:40:21+08:00
//! since: 0.0.2

use super::{Proxy, Transport};
use crate::{
    ApiError,
    compat_clients::{FrpSettings, FrpWireProtocol},
};
use axum::http::StatusCode;
use uuid::Uuid;

/// 从网关链选取实际签发 CA 或自签网关证书，不导出链中夹带的其他材料。
pub(super) fn gateway_trust(cert_chain: &str) -> Result<String, ApiError> {
    tunnel_pki::public_gateway_trust(cert_chain).map_err(|_| {
        ApiError(
            StatusCode::CONFLICT,
            "FRP 网关证书链不完整或签名无效，请配置自签网关证书或补全签发 CA 证书链",
        )
    })
}

/// 对用户输入的 TOML 基本字符串转义，并阻止 frpc 预处理器将双左花括号识别为 Go 模板。
fn quoted(value: &str) -> Result<String, ApiError> {
    serde_json::to_string(value)
        .map(|s| s.replace('{', "\\u007B").replace('\u{007f}', "\\u007F"))
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "FRP 配置字符串编码失败"))
}

/// 依据当前实例、入口认证范围和实际代理生成 frpc.toml。所有证书路径均相对部署目录。
pub(super) fn render(
    settings: &FrpSettings,
    host: &str,
    port: u16,
    id: Uuid,
    key: &str,
    transport: Transport,
    proxies: &[Proxy],
) -> Result<String, ApiError> {
    let mut lines = vec![
        format!("serverAddr = {}", quoted(host)?),
        format!("serverPort = {port}"),
        format!("clientID = \"{id}\""),
        String::new(),
        "auth.method = \"token\"".into(),
        format!("auth.token = {}", quoted(key)?),
    ];
    let scopes = [
        (settings.auth_heartbeats, "\"HeartBeats\""),
        (settings.auth_new_work_conns, "\"NewWorkConns\""),
    ]
    .into_iter()
    .filter_map(|(enabled, name)| enabled.then_some(name))
    .collect::<Vec<_>>();
    if !scopes.is_empty() {
        lines.push(format!("auth.additionalScopes = [{}]", scopes.join(", ")));
    }
    let wire = match settings.wire_protocol {
        FrpWireProtocol::Auto | FrpWireProtocol::V1 => "v1",
        FrpWireProtocol::V2 => "v2",
    };
    lines.extend([
        String::new(),
        format!("transport.protocol = \"{}\"", transport.as_str()),
        format!("transport.wireProtocol = \"{wire}\""),
        format!("transport.tcpMux = {}", settings.tcp_mux),
        "transport.tls.enable = true".into(),
        "transport.tls.trustedCaFile = \"./frp-ca.pem\"".into(),
        "transport.tls.certFile = \"./frpc-cert.pem\"".into(),
        "transport.tls.keyFile = \"./frpc-key.pem\"".into(),
    ]);
    if matches!(transport, Transport::Tcp) {
        lines.push("transport.tls.disableCustomTLSFirstByte = false".into());
    }
    for proxy in proxies {
        lines.extend([
            String::new(),
            "[[proxies]]".into(),
            format!("name = {}", quoted(&proxy.name)?),
            format!("type = \"{}\"", proxy.kind.as_str()),
            format!("localIP = {}", quoted(&proxy.local_host)?),
            format!("localPort = {}", proxy.local_port),
            format!("remotePort = {}", proxy.remote_port),
        ]);
    }
    lines.push(String::new());
    Ok(lines.join("\n"))
}
