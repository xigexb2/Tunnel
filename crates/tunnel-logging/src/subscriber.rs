//! 为两个进程统一配置控制台与文件日志。

use crate::output::FileOutput;
use clap::{Args, ValueEnum};
use std::{
    io,
    path::{Path, PathBuf},
};
use tracing::Level;
use tracing_subscriber::{
    Layer, filter::filter_fn, fmt::format::debug_fn, layer::SubscriberExt, util::SubscriberInitExt,
};

/// 清理日志字段中的控制字符和终端转义，避免日志注入及不可读输出。
fn sanitize_field(field: &str, value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut escape = false;
    for character in value.chars() {
        if escape {
            if character.is_ascii_alphabetic() {
                escape = false;
            }
            continue;
        }
        if character == '\u{1b}' {
            escape = true;
            continue;
        }
        if character.is_control() && character != '\t' {
            output.push(' ');
        } else {
            output.push(character);
        }
    }
    if field == "error" {
        return "[错误详情已隐藏]".to_owned();
    }
    if field == "detail" {
        return sanitize_detail(&output);
    }
    output
}

/// 隐藏审计说明中的完整错误链，保留受控键值和业务结果字段。
pub(crate) fn sanitize_detail(value: &str) -> String {
    let mut result = String::with_capacity(value.len());
    for token in value.split_whitespace() {
        if token.trim_matches(['"', '\'']).starts_with("error=") {
            result.push_str("error=[错误详情已隐藏]");
            break;
        }
        if result.is_empty() {
            result.push_str(token);
        } else {
            result.push(' ');
            result.push_str(token);
        }
    }
    result.chars().take(512).collect()
}

/// 管理日志输出路径、等级和结构化格式的启动参数
#[derive(Args, Eq, PartialEq)]
pub struct LogArgs {
    /// 日志目录，默认使用数据目录同级的 logs
    #[arg(long, global = true, env = "TUNNEL_LOG_PATH", value_name = "DIR")]
    log_path: Option<PathBuf>,
    /// 最低日志级别，默认 info
    #[arg(long, global = true, env = "TUNNEL_LOG_LEVEL", value_enum)]
    log_level: Option<LogLevel>,
}

#[derive(Clone, Copy, Eq, PartialEq, ValueEnum)]
enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    const fn as_tracing(self) -> Level {
        match self {
            Self::Debug => Level::DEBUG,
            Self::Info => Level::INFO,
            Self::Warn => Level::WARN,
            Self::Error => Level::ERROR,
        }
    }
}

/// 持有当前进程的可选文件日志输出
pub struct ProcessLog(Option<FileOutput>);

impl LogArgs {
    /// 启动配置作为命令行与环境变量之后的默认值。
    pub fn apply_config(
        &mut self,
        level: Option<&str>,
        directory: Option<PathBuf>,
    ) -> Result<(), String> {
        if self.log_level.is_none() {
            self.log_level = level
                .map(|value| LogLevel::from_str(value, true))
                .transpose()
                .map_err(|_| "日志级别须为 debug、info、warn 或 error".to_owned())?;
        }
        if self.log_path.is_none() {
            self.log_path = directory;
        }
        Ok(())
    }

    /// 返回显式路径或调用端提供的默认日志路径
    pub fn path<'a>(&'a self, default: &'a Path) -> &'a Path {
        self.log_path.as_deref().unwrap_or(default)
    }

    /// 注册当前进程的日志订阅器，并按配置启用文件输出
    pub fn init(
        &self,
        active_name: &str,
        long_running: bool,
        default_log_path: Option<&Path>,
    ) -> io::Result<ProcessLog> {
        self.init_with_file_paused(active_name, long_running, default_log_path, false)
    }

    /// 恢复中断时延后打开活动文件，避免在文件事务内创建新条目。
    pub fn init_with_file_paused(
        &self,
        active_name: &str,
        long_running: bool,
        default_log_path: Option<&Path>,
        paused: bool,
    ) -> io::Result<ProcessLog> {
        let directory = self.log_path.as_deref().or(default_log_path);
        let output = directory
            .map(|path| FileOutput::open(path.join(active_name), paused))
            .transpose()?;
        self.init_output(active_name, long_running, output, None)
    }

    /// 文件输出不可用时继续使用终端，业务启动不依赖日志目录。
    pub fn init_best_effort(
        &self,
        active_name: &str,
        long_running: bool,
        default_log_path: Option<&Path>,
        resolve: impl FnOnce(&Path) -> io::Result<PathBuf>,
    ) -> io::Result<ProcessLog> {
        let directory = self.log_path.as_deref().or(default_log_path);
        let output = directory
            .map(|path| FileOutput::open(resolve(path)?.join(active_name), false))
            .transpose();
        let (file, file_error) = match output {
            Ok(file) => (file, None),
            Err(error) => (None, Some(error)),
        };
        self.init_output(active_name, long_running, file, file_error)
    }

    fn init_output(
        &self,
        active_name: &str,
        long_running: bool,
        file: Option<FileOutput>,
        file_error: Option<io::Error>,
    ) -> io::Result<ProcessLog> {
        let level = self.log_level.unwrap_or(LogLevel::Info).as_tracing();
        let writes_file = file.is_some();
        let output_enabled = move |metadata: &tracing::Metadata<'_>| {
            // 协议库的内部诊断可能包含口令和业务数据，两个输出都禁止开启。
            let target = metadata.target();
            *metadata.level() <= level
                && !target.starts_with("russh")
                && !target.starts_with("tokio_kcp::session")
                && !target.starts_with("tungstenite::handshake")
                && !target.starts_with("tungstenite::protocol")
        };
        // 统一输出为可读的业务字段，隐藏内部 runtime_event 和模块路径噪声。
        let fields = debug_fn(|writer, field, value| {
            if matches!(field.name(), "runtime_event" | "audit_event") {
                return Ok(());
            }
            let name = match field.name() {
                "actor" => "主体",
                "actor_type" => "主体类型",
                "actor_id" => "主体编号",
                "client_id" => "客户端",
                "source" | "peer" => "来源",
                "source_ip" => "来源IP",
                "source_port" => "来源端口",
                "location" | "local" | "target" => "位置",
                "local_port" => "本地端口",
                "destination" => "目标",
                "destination_ip" => "目标IP",
                "destination_port" => "目标端口",
                "operation" | "action" => "操作",
                "status" | "outcome" | "result" => "结果",
                "decision" => "决策",
                "resource_type" => "资源类型",
                "resource_name" => "资源",
                "mapping_path" => "映射路径",
                "connection_id" => "连接",
                "phase" => "阶段",
                "protocol" => "协议",
                "policy_scope" => "策略范围",
                "policy_group" => "安全组",
                "policy_rule" => "策略规则",
                "security_action" => "安全动作",
                "close_reason" => "关闭原因",
                "detail" => "说明",
                "error" => "错误",
                "message" => "说明",
                other => other,
            };
            let value = sanitize_field(field.name(), &format!("{value:?}"));
            write!(writer, " {name}={value}")
        });
        // 文件归档和标准错误各自独立输出完整的允许级别，便于容器日志系统实时采集。
        let terminal = tracing_subscriber::fmt::layer()
            .with_target(false)
            .fmt_fields(fields.clone())
            .with_filter(filter_fn(output_enabled));
        let archive = file.as_ref().map(|writer| {
            tracing_subscriber::fmt::layer()
                .with_target(false)
                .fmt_fields(fields)
                .with_ansi(false)
                .with_writer(writer.clone())
                .with_filter(filter_fn(move |meta| {
                    !meta.target().starts_with("tunnel_console::") && output_enabled(meta)
                }))
        });
        // 运行日志与终端、文件的过滤范围不同。对可收录的事件逐次判定，
        // 避免复用同一线程上其他组件留下的分层过滤状态。
        let runtime = (long_running && active_name == "server.log").then(|| {
            let filter = tracing_subscriber::filter::dynamic_filter_fn(|meta, _| {
                crate::runtime::enabled(meta)
            })
            .with_callsite_filter(|meta| {
                if crate::runtime::enabled(meta) {
                    tracing::subscriber::Interest::sometimes()
                } else {
                    tracing::subscriber::Interest::never()
                }
            });
            crate::runtime::RuntimeLayer.with_filter(filter)
        });
        tracing_subscriber::registry()
            .with(terminal)
            .with(archive)
            .with(runtime)
            .try_init()
            .map_err(io::Error::other)?;
        if let Some(error) = file_error {
            tracing::warn!(%error, "文件日志不可用，继续输出到控制台");
        }
        if long_running || writes_file {
            tracing::debug!(runtime_event = "logging.configured", "日志设置已生效");
            tracing::info!(runtime_event = "server.started", "命令已启动");
        }
        Ok(ProcessLog(file))
    }
}

impl ProcessLog {
    /// 停止文件归档，释放活动文件与日志锁。暂停期间输出到终端。
    pub fn suspend_file(&self) -> io::Result<()> {
        self.0.as_ref().map_or(Ok(()), FileOutput::suspend)
    }

    /// 重新打开当前路径中的日志文件并启动归档线程。
    pub fn resume_file(&self) -> io::Result<()> {
        self.0.as_ref().map_or(Ok(()), FileOutput::resume)
    }

    /// 收尾文件日志，保留调用端原有的业务执行结果
    pub fn finish<T, E>(self, result: Result<T, E>) -> Result<T, E> {
        if result.is_err() {
            // 命令行仍报告详细错误，避免把配置内容或凭据写入长期保存的日志。
            tracing::error!(runtime_event = "server.failed", "命令执行失败");
        }
        result
    }
}

impl Drop for ProcessLog {
    fn drop(&mut self) {
        if let Err(error) = self.suspend_file() {
            eprintln!("关闭文件日志失败：{error}");
        }
    }
}
