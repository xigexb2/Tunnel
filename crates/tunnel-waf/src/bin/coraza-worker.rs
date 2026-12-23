//! 纯 Rust WAF worker 进程入口。

#![forbid(unsafe_code)]

use anyhow::{Context, Result};
use clap::Parser;
use serde::Deserialize;
use std::{fs, path::PathBuf};
use tunnel_waf::{Engine, Limits, WafMode, WorkerServer};

#[derive(Parser, Debug)]
#[command(about = "xigexb-tunnel 纯 Rust WAF worker")]
struct Args {
    /// worker 使用的本地管道路径。Windows 传入 Named Pipe 名称。
    #[arg(long, env = "TUNNEL_WAF_WORKER_SOCKET")]
    socket: Option<PathBuf>,
    /// 启动时加载包含 mode、limits、seclang 的 JSON 策略文件，可由管理接口通过 reload 更新。
    #[arg(long, env = "TUNNEL_WAF_POLICY_FILE")]
    policy_file: Option<PathBuf>,
    /// 单帧最大字节数。
    #[arg(long, env = "TUNNEL_WAF_WORKER_MAX_FRAME_BYTES", default_value_t = 8 * 1024 * 1024)]
    max_frame_bytes: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    mode: WafMode,
    limits: Limits,
    #[serde(default)]
    seclang: String,
}

fn main() -> Result<()> {
    let args = Args::parse();
    anyhow::ensure!(
        (64 * 1024..=64 * 1024 * 1024).contains(&args.max_frame_bytes),
        "WAF worker 帧大小无效"
    );
    tracing_subscriber::fmt().with_target(false).init();
    let engine = load_engine(args.policy_file.as_deref())?;
    let server = WorkerServer::new(engine, args.max_frame_bytes)?;
    let socket = args.socket.unwrap_or_else(default_socket_path);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("启动 WAF worker 运行时失败")?;
    runtime.block_on(server.serve_unix(socket))
}

#[cfg(unix)]
fn default_socket_path() -> PathBuf {
    PathBuf::from("/run/xigexb-tunnel/waf.sock")
}

#[cfg(windows)]
fn default_socket_path() -> PathBuf {
    PathBuf::from(r"\\.\pipe\xigexb-tunnel-waf")
}

#[cfg(not(any(unix, windows)))]
fn default_socket_path() -> PathBuf {
    PathBuf::from("waf-worker")
}

fn load_engine(path: Option<&std::path::Path>) -> Result<Engine> {
    let Some(path) = path else {
        return Engine::new(WafMode::Detect, Limits::default(), String::new());
    };
    let bytes =
        fs::read(path).with_context(|| format!("读取 WAF 策略文件 {} 失败", path.display()))?;
    let policy: Policy = serde_json::from_slice(&bytes)
        .with_context(|| format!("解析 WAF 策略文件 {} 失败", path.display()))?;
    Engine::new(policy.mode, policy.limits, policy.seclang)
}
