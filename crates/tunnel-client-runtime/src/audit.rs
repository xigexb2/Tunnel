//! 客户端业务审计事件的统一字段与级别。

use tracing::Level;

/// 客户端审计日志固定目标，便于服务端和日志采集器单独检索。
pub(crate) const TARGET: &str = "tunnel_client::audit";

/// 记录一次成功的客户端业务操作。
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

/// 记录已开始但尚未完成的客户端业务操作。
pub(crate) fn started(actor: &'static str, location: &str, operation: &'static str, detail: &str) {
    tracing::event!(
        target: TARGET,
        Level::INFO,
        audit_event = "client.operation",
        actor,
        location,
        operation,
        status = "started",
        detail,
    );
}

/// 记录一次失败、拦截或异常结束的客户端业务操作。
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
