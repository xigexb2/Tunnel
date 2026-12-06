//! 根据对象存储端点确定实际寻址方式。

use url::Url;

/// 阿里云 OSS 标准地域端点只接受带桶名的域名。
pub(in crate::backup) fn path_style(endpoint: &str, bucket: &str, requested: bool) -> bool {
    if !requested {
        return false;
    }
    let Ok(url) = Url::parse(endpoint) else {
        return true;
    };
    if url.scheme() != "https" || url.port().is_some() {
        return true;
    }
    let Some(host) = url
        .host_str()
        .and_then(|host| host.strip_suffix(".aliyuncs.com"))
    else {
        return true;
    };
    let host = host.strip_prefix(&format!("{bucket}.")).unwrap_or(host);
    let Some(region) = host.strip_prefix("oss-") else {
        return true;
    };
    !(region.contains('-')
        && region.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        }))
}
