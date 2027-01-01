//! 客户端进程本地运维和设备扩展的审计日志字段。

use tracing::Level;

/// 客户端审计日志固定目标，便于从运行诊断日志中过滤业务事件。
pub(crate) const TARGET: &str = "tunnel_client::audit";

/// 记录成功的本地客户端操作。
pub(crate) fn success(actor: &'static str, location: &str, operation: &'static str, detail: &str) {
    tracing::event!(
        target: TARGET,
        Level::INFO,
        audit_event = "client.operation",
        actor,
        location,
        operation,
        status = "success",
        detail,
    );
}

/// 记录失败、拒绝或重试中的本地客户端操作。
pub(crate) fn failure(
    actor: &'static str,
    location: &str,
    operation: &'static str,
    status: &'static str,
    detail: &str,
) {
    tracing::event!(
        target: TARGET,
        Level::WARN,
        audit_event = "client.operation",
        actor,
        location,
        operation,
        status,
        detail,
    );
}
