//! 校验业务访问路径和目标套接字地址。

use anyhow::{Result, ensure};
use std::net::SocketAddr;

/// 只接收无编码的规范路径，避免网关和代理对路径解释不一致
pub fn validate_path(path: &str) -> Result<()> {
    ensure!(
        path.len() <= 128 && path.starts_with('/'),
        "路径必须以斜线开始且不超过 128 字节"
    );
    ensure!(
        path[1..].split('/').all(|part| !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))),
        "路径只允许字母、数字、短横线和下划线"
    );
    ensure!(
        path != "/_xigexb" && !path.starts_with("/_xigexb/"),
        "保留路径不能分配给业务"
    );
    Ok(())
}

/// 目标由管理员选择，并由 provider 的本地精确许可列表再次限制
pub fn validate_target(target: SocketAddr) -> Result<()> {
    ensure!(
        target.port() != 0 && !target.ip().is_unspecified() && !target.ip().is_multicast(),
        "目标地址无效"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Request, binary};
    use std::collections::BTreeMap;

    #[test]
    fn path_is_canonical_and_reserved_namespace_is_closed() {
        assert!(validate_path("/team-one/dns_1").is_ok());
        for path in [
            "/",
            "/_xigexb",
            "/_xigexb/control",
            "/a//b",
            "/a/../b",
            "/a%2Fb",
            "/a?b",
            "/a/",
        ] {
            assert!(validate_path(path).is_err(), "{path}");
        }
    }

    #[test]
    fn public_request_cannot_override_target() {
        let mut fields = BTreeMap::from([
            ("op", "visit_managed"),
            ("kind", "tcp"),
            ("grant", "1ebdf402-a5d2-4777-94fe-beb9300423fd"),
        ]);
        assert!(matches!(
            binary::decode::<Request>(&binary::encode(&fields).unwrap()),
            Ok(Request::VisitManaged { .. })
        ));
        fields.insert("target", "127.0.0.1:1");
        assert!(binary::decode::<Request>(&binary::encode(&fields).unwrap()).is_err());
        assert!(validate_target("0.0.0.0:53".parse().unwrap()).is_err());
        assert!(validate_target("127.0.0.1:53".parse().unwrap()).is_ok());
    }
}
