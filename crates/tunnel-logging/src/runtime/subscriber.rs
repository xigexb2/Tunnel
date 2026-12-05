//! 仅从明确的服务端日志来源采集，业务字段不进入管理台。

use super::{Level, global};
use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
};
use tracing_subscriber::{Layer, layer::Context};

/// 把允许的服务端 tracing 事件写入运行日志
pub(crate) struct RuntimeLayer;

impl<S: Subscriber> Layer<S> for RuntimeLayer {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let metadata = event.metadata();
        let Some(component) = component(metadata.target()) else {
            return;
        };
        let level = match *metadata.level() {
            tracing::Level::DEBUG => Level::Debug,
            tracing::Level::INFO => Level::Info,
            tracing::Level::WARN => Level::Warn,
            tracing::Level::ERROR => Level::Error,
            _ => return,
        };
        let mut code = EventCode::default();
        event.record(&mut code);
        if code.0.is_none() && level < Level::Warn {
            return;
        }
        // 事件说明来自固定代码，诊断位置来自编译期元数据。
        let message = || {
            code.0.map_or_else(
                || {
                    let module = metadata.module_path().unwrap_or(metadata.target());
                    let line = metadata.line().unwrap_or_default();
                    format!("运行诊断（{module}:{line}）")
                },
                str::to_owned,
            )
        };
        global().lock().record(level, component, message);
    }
}

/// 判断事件元数据是否适合进入管理运行日志
pub(crate) fn enabled(metadata: &Metadata<'_>) -> bool {
    metadata.is_event()
        && component(metadata.target()).is_some()
        && (*metadata.level() <= tracing::Level::WARN
            || metadata.fields().field("runtime_event").is_some())
}

fn component(target: &str) -> Option<&'static str> {
    if target == "server" || target.starts_with("server::") {
        Some("server")
    } else if target.starts_with("tunnel_gateway") {
        Some("gateway")
    } else if target.starts_with("tunnel_management") {
        Some("management")
    } else if target.starts_with("tunnel_storage") {
        Some("storage")
    } else if target.starts_with("tunnel_notifications") {
        Some("notifications")
    } else if target.starts_with("tunnel_session") {
        Some("session")
    } else if target.starts_with("tunnel_logging") {
        Some("logging")
    } else {
        None
    }
}

#[derive(Default)]
struct EventCode(Option<&'static str>);

impl Visit for EventCode {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() != "runtime_event" {
            return;
        }
        self.0 = match value {
            "logging.configured" => Some("日志设置已生效"),
            "server.started" => Some("服务进程已启动"),
            "server.failed" => Some("服务命令执行失败"),
            "history.unavailable" => Some("审计数据库暂时不可写"),
            "history.full" => Some("审计队列达到容量上限"),
            "jobs.schedule_failed" => Some("无法调度后台任务"),
            "jobs.failed" => Some("后台任务失败"),
            "gateway.runtime_failed" => Some("网关连接任务异常退出"),
            "ingress.health_failed" => Some("公网健康检查任务异常退出"),
            "ingress.tcp_accept_failed" => Some("原生 TCP 接入失败"),
            _ => None,
        };
    }

    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
}
