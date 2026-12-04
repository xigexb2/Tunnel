//! 公网路由的持久设置和管理 API 共享普通配置，注册钩子注解仅存入内部字段。

use super::PublicRouteConfig;
use anyhow::{Result, ensure};
use serde_json::{Map, Value};

const REGISTERED_HEADERS: &str = "registered_hook_headers";

pub(super) fn encode(config: &PublicRouteConfig) -> Result<String> {
    if config.registered_hook_headers.is_empty() {
        return Ok(serde_json::to_string(config)?);
    }
    let mut settings = serde_json::to_value(config)?;
    settings
        .as_object_mut()
        .expect("公网路由配置总是对象")
        .insert(
            REGISTERED_HEADERS.to_owned(),
            serde_json::to_value(&config.registered_hook_headers)?,
        );
    Ok(serde_json::to_string(&settings)?)
}

pub(crate) fn decode(settings: &str) -> Result<PublicRouteConfig> {
    // 旧路由沿用直接反序列化，并继续支持历史 PROXY 协议字段。
    let original = match crate::decode_persisted_route(settings) {
        Ok(config) => return Ok(config),
        Err(error) => error,
    };
    let mut settings: Map<String, Value> = serde_json::from_str(settings)?;
    let Some(headers) = settings.remove(REGISTERED_HEADERS) else {
        return Err(original.into());
    };
    let mut config: PublicRouteConfig = serde_json::from_value(Value::Object(settings))?;
    config.registered_hook_headers = serde_json::from_value(headers)?;
    config.registered_hook_headers.validate()?;
    ensure!(
        config.kind == super::PublicKind::Http,
        "仅 HTTP 支持注册钩子注解"
    );
    Ok(config)
}
