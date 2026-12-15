//! 选择实际成员后确定上游请求目标、Host 和响应重定向。
use anyhow::{Context, Result};
use hyper::{
    HeaderMap, Request,
    header::{HOST, HeaderValue, LOCATION},
    http::uri::Authority,
};
use tunnel_storage::{PublicRouteConfig, WebOrigin};

pub(super) fn request<B>(
    req: &mut Request<B>,
    config: &PublicRouteConfig,
    origin: &WebOrigin,
) -> Result<()> {
    let options = config.web_proxy.as_ref();
    let explicit_host = config
        .request_header_rules
        .iter()
        .any(|rule| rule.name.eq_ignore_ascii_case("host"));
    if !explicit_host {
        let mode = options.and_then(|o| o.host_mode.as_deref());
        let value = match mode {
            Some("original") => None,
            Some("domain") => {
                let host = req.headers().get(HOST).context("缺少公网 Host")?;
                let authority = Authority::try_from(host.as_bytes())?;
                Some(HeaderValue::from_str(authority.host())?)
            }
            Some("proxy") => Some(HeaderValue::from_str(
                origin.authority.as_deref().unwrap_or(&origin.endpoint),
            )?),
            _ => origin
                .authority
                .as_deref()
                .map(HeaderValue::from_str)
                .transpose()?,
        };
        if let Some(value) = value {
            req.headers_mut().insert(HOST, value);
        }
    }
    if let Some(options) = options {
        for name in &options.clear_request_headers {
            req.headers_mut().remove(name);
        }
    }
    // proxy_pass 没有指定 URI 时保留原路径，显式斜杠则替换匹配的前缀。
    if let Some(base) = origin.path.as_deref()
        && req.uri().path() != "*"
    {
        let suffix = req
            .uri()
            .path()
            .strip_prefix(&config.path)
            .context("回源路径未匹配")?;
        let mut path = base.to_owned();
        if base.ends_with('/') && suffix.starts_with('/') {
            path.pop();
        }
        path.push_str(suffix);
        if let Some(query) = req.uri().query() {
            path.push('?');
            path.push_str(query);
        }
        *req.uri_mut() = path.parse()?;
    }
    Ok(())
}

pub(super) fn response(headers: &mut HeaderMap, config: &PublicRouteConfig) -> Result<()> {
    let Some(options) = config.web_proxy.as_ref() else {
        return Ok(());
    };
    for name in &options.hide_headers {
        headers.remove(name);
    }
    if let Some(rule) = &options.redirect
        && let Some(location) = headers.get_mut(LOCATION)
        && let Ok(value) = location.to_str()
        && let Some(rest) = value.strip_prefix(&rule.from)
    {
        *location = HeaderValue::from_str(&format!("{}{rest}", rule.to))?;
    }
    Ok(())
}
