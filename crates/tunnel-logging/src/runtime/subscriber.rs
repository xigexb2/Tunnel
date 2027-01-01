//! 仅从明确的服务端和客户端审计来源采集，业务字段按白名单进入管理台。

use super::{Level, global};
use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
};
use tracing_subscriber::{Layer, layer::Context};

/// 把允许的服务端和客户端 tracing 事件写入运行日志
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
        // 仅处理内部显式标记的流程事件。第三方错误与任意业务字段仍不进入管理台。
        if (metadata.fields().field("runtime_event").is_some()
            || metadata.fields().field("audit_event").is_some())
            && (metadata.target().starts_with("tunnel_console::")
                || metadata.target().starts_with("tunnel_audit::")
                || metadata.target().starts_with("tunnel_client::")
                || metadata.target().starts_with("tunnel_management::acme::"))
        {
            let mut step = Step::default();
            event.record(&mut step);
            if step.allowed {
                let component = if step.acme { "acme" } else { component };
                global().lock().record(level, component, || {
                    let message = if step.message.is_empty() {
                        step.event
                    } else {
                        step.message
                    };
                    message + &step.details
                });
                return;
            }
        }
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
            || metadata.fields().field("runtime_event").is_some()
            || metadata.fields().field("audit_event").is_some())
}

fn component(target: &str) -> Option<&'static str> {
    if let Some(name) = target.strip_prefix("tunnel_console::") {
        return match name {
            "server" => Some("server"),
            "client" => Some("client"),
            "gateway" => Some("gateway"),
            "management" => Some("management"),
            _ => None,
        };
    }
    if let Some(name) = target.strip_prefix("tunnel_audit::") {
        return match name {
            "client" => Some("client"),
            "gateway" => Some("gateway"),
            "management" => Some("management"),
            "server" => Some("server"),
            _ => Some("audit"),
        };
    }
    if target.starts_with("tunnel_client::") {
        return Some("client");
    }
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

/// 只收录受控事件的固定说明及允许显示的诊断字段，不接收任意请求内容。
#[derive(Default)]
struct Step {
    allowed: bool,
    acme: bool,
    audit_allowed: Option<bool>,
    event: String,
    message: String,
    details: String,
}

/// 限制管理台显示内容，拒绝请求、凭据和命中样本等未登记字段。
fn label(key: &str) -> Option<&'static str> {
    Some(match key {
        "actor_type" => "主体类型",
        "actor_id" => "主体",
        "client_id" => "客户端",
        "resource_type" => "资源类型",
        "resource_name" => "资源",
        "mapping_path" => "映射路径",
        "connection_id" => "连接",
        "phase" => "阶段",
        "decision" => "决策",
        "policy_scope" => "策略范围",
        "policy_group" => "安全组",
        "policy_rule" => "策略规则",
        "detail" => "说明",
        "error" => "错误",
        "queue_capacity" => "队列容量",
        "actor" => "主体",
        "source" => "来源",
        "source_ip" => "来源IP",
        "source_port" => "来源端口",
        "location" => "位置",
        "destination" => "目标",
        "destination_ip" => "目标IP",
        "destination_port" => "目标端口",
        "operation" => "操作",
        "outcome" => "业务结果",
        "domain" => "域名",
        "provider" => "服务商",
        "connection" => "连接",
        "peer" => "对端",
        "business" => "穿透业务",
        "client" => "客户端",
        "visitor" => "访问端",
        "group" => "安全组",
        "scope" => "范围",
        "rule" => "规则",
        "waf" => "WAF",
        "action" => "判定",
        "stage" => "阶段",
        "protocol" => "协议",
        "local_port" => "本地端口",
        "bytes_up" => "上行字节",
        "bytes_down" => "下行字节",
        "count" => "数量",
        "elapsed_ms" => "耗时(ms)",
        "status" => "状态",
        "code" => "代码",
        "next_attempt_at" => "下次尝试",
        "renewal_at" => "续签时间",
        "certificate" => "证书编号",
        _ => return None,
    })
}

impl Visit for Step {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "runtime_event" => {
                self.acme = value == "acme.step";
                if self.audit_allowed.is_none() {
                    self.allowed = self.acme || value == "console.step";
                }
            }
            "audit_event" => {
                let allowed = matches!(
                    value,
                    "client.operation"
                        | "tunnel.connection"
                        | "security.admission"
                        | "activity.persist"
                        | "activity.queue"
                );
                self.audit_allowed = Some(allowed);
                self.allowed = allowed;
                if allowed {
                    self.event = value.chars().take(96).collect();
                }
            }
            "message" => self.message = value.chars().take(128).collect(),
            key => {
                if let Some(name) = label(key)
                    && !value.is_empty()
                    && self.details.len() < 1536
                {
                    self.details.push(' ');
                    self.details.push_str(name);
                    self.details.push('=');
                    if key == "error" {
                        self.details.push_str("[错误详情已隐藏]");
                    } else if key == "detail" {
                        self.details
                            .extend(crate::subscriber::sanitize_detail(value).chars().take(256));
                    } else {
                        self.details
                            .extend(value.chars().filter(|c| !c.is_control()).take(256));
                    }
                }
            }
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" || label(field.name()).is_some() {
            self.record_str(field, &format!("{value:?}"));
        }
    }
}
