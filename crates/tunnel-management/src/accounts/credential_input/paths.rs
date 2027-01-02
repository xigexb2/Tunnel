//! 一次性凭据挑战支持的管理接口路径。

use axum::http::Uri;
use uuid::Uuid;

pub(super) fn accepts(path: &str) -> bool {
    let Ok(uri) = path.parse::<Uri>() else {
        return false;
    };
    if uri.scheme().is_some() || uri.authority().is_some() {
        return false;
    }
    match uri.path().split('/').collect::<Vec<_>>().as_slice() {
        [
            "",
            "login"
            | "password"
            | "two-factor"
            | "accounts"
            | "notification-channels"
            | "download-proxies"
            | "mqtt-relays",
        ] => uri.query().is_none(),
        ["", "two-factor", "setup" | "enable"] => uri.query().is_none(),
        ["", "public-domain-certificates", "private-key"] => uri.query().is_none(),
        ["", "public-certificates", id, "download"] => {
            // 独立证书使用 UUID，从域名登记的证书使用无填充的指纹。
            (Uuid::parse_str(id).is_ok()
                || (id.len() == 43
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))))
                && uri.query().is_none()
        }
        ["", "accounts", username] => {
            (3..=40).contains(&username.len())
                && username.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'_')
                })
                && uri.query().is_none()
        }
        [
            "",
            "clients",
            id,
            "access" | "revoke" | "certificate" | "frp-certificate" | "key" | "deployment",
        ]
        | ["", "clients", id, "certificate", "recover"] => {
            Uuid::parse_str(id).is_ok() && uri.query().is_none()
        }
        ["", "endpoints", id, "key"] => Uuid::parse_str(id).is_ok() && uri.query().is_none(),
        ["", "settings", "compat-clients", "frp" | "neutrino"]
        | ["", "settings", "compat-clients", "neutrino", "truststore"] => uri.query().is_none(),
        ["", "system", "backup", "settings" | "test"] => uri.query().is_none(),
        ["", "system", "backup", "records", id, "restore"] => {
            Uuid::parse_str(id).is_ok() && uri.query().is_none()
        }
        ["", "download-proxies", "import"] => uri.query().is_none(),
        [
            "",
            "download-proxies" | "notification-channels" | "mqtt-relays",
            id,
        ] => Uuid::parse_str(id).is_ok() && uri.query().is_none(),
        _ => false,
    }
}
