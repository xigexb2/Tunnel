//! 为两个进程统一配置控制台与文件日志。

use crate::RollingFile;
use clap::{Args, ValueEnum};
use std::{
    io,
    path::{Path, PathBuf},
};
use tracing::Level;
use tracing_subscriber::{Layer, filter::filter_fn, layer::SubscriberExt, util::SubscriberInitExt};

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

pub struct ProcessLog(Option<RollingFile>);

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

    pub fn path<'a>(&'a self, default: &'a Path) -> &'a Path {
        self.log_path.as_deref().unwrap_or(default)
    }

    pub fn init(
        &self,
        active_name: &str,
        long_running: bool,
        default_log_path: Option<&Path>,
    ) -> io::Result<ProcessLog> {
        let file = self
            .log_path
            .as_deref()
            .or(default_log_path)
            .map(|directory| {
                let path = directory.join(active_name);
                RollingFile::open(&path).map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("打开日志 {} 失败：{error}", path.display()),
                    )
                })
            })
            .transpose()?;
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
        let terminal = tracing_subscriber::fmt::layer().with_filter(filter_fn(move |metadata| {
            output_enabled(metadata) && (!writes_file || *metadata.level() == Level::ERROR)
        }));
        let archive = file.as_ref().map(|writer| {
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(writer.clone())
                .with_filter(filter_fn(output_enabled))
        });
        let runtime = (long_running && active_name == "server.log")
            .then(|| crate::runtime::RuntimeLayer.with_filter(filter_fn(crate::runtime::enabled)));
        tracing_subscriber::registry()
            .with(terminal)
            .with(archive)
            .with(runtime)
            .try_init()
            .map_err(io::Error::other)?;
        if long_running || writes_file {
            tracing::debug!(runtime_event = "logging.configured", "日志设置已生效");
            tracing::info!(runtime_event = "server.started", "命令已启动");
        }
        Ok(ProcessLog(file))
    }
}

impl ProcessLog {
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
        if let Some(writer) = self.0.take()
            && let Err(error) = writer.shutdown()
        {
            eprintln!("关闭文件日志失败：{error}");
        }
    }
}
