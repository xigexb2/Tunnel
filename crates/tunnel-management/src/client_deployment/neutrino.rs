//! 沿用官方 Solon 配置解析语义，将工作目录内的 JKS 与登录凭据配套导出。
//! author: xigexb
//! data: 2026-12-12T13:43:15+08:00
//! since: 0.0.2

use super::{Draft, Files, invalid, unavailable};
use crate::{
    ApiError,
    compat_clients::{NeutrinoCredential, NeutrinoSettings, jks},
    failure,
};

pub(super) fn bindings<'a>(
    settings: &'a NeutrinoSettings,
    device: &'a str,
) -> impl Iterator<Item = &'a NeutrinoCredential> {
    settings
        .credentials
        .iter()
        .flatten()
        .filter(move |entry| entry.provider_id == device)
}

pub(super) fn build(
    input: &Draft,
    settings: &NeutrinoSettings,
    host: &str,
    port: u16,
    key: &str,
    client_id: &str,
) -> Result<Files, ApiError> {
    if input
        .revision
        .is_some_and(|expected| expected != settings.revision)
    {
        return Err(unavailable("中微子设置已更新，请刷新配置和信任库"));
    }
    let tls = input.tls.unwrap_or(settings.tls_cert_pem.is_some());
    let variable = "${";
    let escape = |value: &str| {
        serde_json::to_string(&value.replace(variable, "${tunnel-config-export-dollar}{"))
            .map_err(failure)
    };
    let mut config = String::new();
    if [host, key, client_id]
        .iter()
        .any(|val| val.contains(variable))
    {
        config.push_str("tunnel-config-export-dollar: \"$\"\n");
    }
    config.push_str(&format!("neutrino:\n  proxy:\n    tunnel:\n      server-ip: {}\n      server-port: {port}\n      ssl-enable: {tls}\n      license-key: {}\n      client-id: {}\n",escape(host)?,escape(key)?,escape(client_id)?));
    if tls {
        config.push_str("      jks-path: \"./neutrino-trust.jks\"\n      key-store-password: \"${STORE_PASS}\"\n");
    }
    let mut files = Files::new("app.yml", config);
    if tls {
        let cert = settings
            .tls_cert_pem
            .as_ref()
            .ok_or_else(|| unavailable("请先保存中微子 TLS 证书"))?;
        let data = if input.needs("neutrino-trust.jks") {
            let password = input
                .jks_password
                .as_ref()
                .ok_or_else(|| invalid("请设置 JKS 密码"))?;
            Some(jks::export(cert, password).map_err(|_| invalid("中微子证书或 JKS 密码无效"))?)
        } else {
            None
        };
        files.register("neutrino-trust.jks", data);
    }
    Ok(files)
}
