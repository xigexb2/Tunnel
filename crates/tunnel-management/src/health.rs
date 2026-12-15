//! 统一健康检查的局部更新语义和管理接口的敏感字段过滤。
//!
//! 创建时间：2026-12-15T17:19:00+08:00
//! 版本：0.0.3
//! 作者：xigexb

use serde::{Deserialize, Deserializer};
use tunnel_storage::PublicHealthCheck;

/// 原生目标组和 WebSocket 路径均允许省略检查配置，显式传入空值才会移除。
pub(crate) fn present<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<Option<Option<PublicHealthCheck>>, D::Error> {
    Option::deserialize(input).map(Some)
}

/// 非编辑者可查看检查方式和运行结果，不能读取实际发送的报文与校验材料。
pub(crate) fn redact(check: &mut Option<PublicHealthCheck>) {
    if let Some(check) = check {
        check.path = None;
        check.headers.clear();
        check.body_contains = None;
        check.body_not_contains = None;
        check.server_name = None;
        check.udp_payload_hex.clear();
        check.udp_expect_hex.clear();
    }
}
