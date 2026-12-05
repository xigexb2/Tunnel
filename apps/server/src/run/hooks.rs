//! 服务端插件启动参数

use anyhow::{Context, Result};
use clap::Args;
use std::{collections::BTreeSet, net::SocketAddr, path::PathBuf, time::Duration};
use tunnel_gateway::{HookChain, ServerHooks};

/// 监听探测和网关辅助服务参数
#[derive(Args, Clone)]
pub(super) struct HookArgs {
    /// 控制和访问入口的 OIDC 策略文件，绑定签发者、受众和设备主体
    #[arg(long, env = "TUNNEL_OIDC_SERVER_FILE", value_name = "FILE")]
    oidc_server_file: Option<PathBuf>,
    /// 设备控制登录的回环 HTTP 钩子，可重复指定并依次执行
    #[arg(long, value_name = "IP:PORT")]
    device_login_hook: Vec<SocketAddr>,
    /// 整条登录钩子链的总超时，默认 1000 毫秒
    #[arg(long, requires = "device_login_hook")]
    device_login_hook_timeout_ms: Option<u64>,
    /// 同时执行登录钩子的会话数，默认 32
    #[arg(long, requires = "device_login_hook")]
    device_login_hook_max_inflight: Option<usize>,
    /// 设备控制心跳的回环 HTTP 钩子，可重复指定并依次执行
    #[arg(long, value_name = "IP:PORT")]
    control_heartbeat_hook: Vec<SocketAddr>,
    /// 整条心跳钩子链的总超时，默认 1000 毫秒
    #[arg(long, requires = "control_heartbeat_hook")]
    control_heartbeat_hook_timeout_ms: Option<u64>,
    /// 同时执行心跳钩子的会话数，默认 32
    #[arg(long, requires = "control_heartbeat_hook")]
    control_heartbeat_hook_max_inflight: Option<usize>,
    /// 工作票据绑定的回环 HTTP 钩子，可重复指定并依次执行
    #[arg(long, value_name = "IP:PORT")]
    work_connection_hook: Vec<SocketAddr>,
    /// 整条工作连接钩子链的总超时，默认 1000 毫秒
    #[arg(long, requires = "work_connection_hook")]
    work_connection_hook_timeout_ms: Option<u64>,
    /// 同时执行工作连接钩子的会话数，默认 32
    #[arg(long, requires = "work_connection_hook")]
    work_connection_hook_max_inflight: Option<usize>,
    /// 创建或修改映射前的回环 HTTP 注册钩子，可重复指定
    #[arg(long, value_name = "IP:PORT")]
    new_proxy_hook: Vec<SocketAddr>,
    #[arg(long, requires = "new_proxy_hook")]
    new_proxy_hook_timeout_ms: Option<u64>,
    #[arg(long, requires = "new_proxy_hook")]
    new_proxy_hook_max_inflight: Option<usize>,
    /// 映射关闭后的回环 HTTP 通知钩子，可重复指定
    #[arg(long, value_name = "IP:PORT")]
    close_proxy_hook: Vec<SocketAddr>,
    #[arg(long, requires = "close_proxy_hook")]
    close_proxy_hook_timeout_ms: Option<u64>,
    #[arg(long, requires = "close_proxy_hook")]
    close_proxy_hook_max_inflight: Option<usize>,
    /// 新业务接入的回环 HTTP 准入钩子，可重复指定
    #[arg(long, value_name = "IP:PORT")]
    new_user_connection_hook: Vec<SocketAddr>,
    #[arg(long, requires = "new_user_connection_hook")]
    new_user_connection_hook_timeout_ms: Option<u64>,
    #[arg(long, requires = "new_user_connection_hook")]
    new_user_connection_hook_max_inflight: Option<usize>,
}

impl HookArgs {
    /// 同一个插件可处理多种事件，预留每个实际使用的端口
    pub(super) fn reserved_endpoints(&self) -> Vec<(&'static str, Option<SocketAddr>)> {
        let mut ports = BTreeSet::new();
        [
            ("设备登录钩子", &self.device_login_hook),
            ("控制心跳钩子", &self.control_heartbeat_hook),
            ("工作连接钩子", &self.work_connection_hook),
            ("映射注册钩子", &self.new_proxy_hook),
            ("映射关闭钩子", &self.close_proxy_hook),
            ("业务连接钩子", &self.new_user_connection_hook),
        ]
        .into_iter()
        .flat_map(|(name, endpoints)| endpoints.iter().map(move |&address| (name, address)))
        .filter(|(_, address)| ports.insert(address.port()))
        .map(|(name, address)| (name, Some(address)))
        .collect()
    }

    /// 校验并组装网关代次使用的辅助服务钩子
    pub(super) fn build(self) -> Result<ServerHooks> {
        let login = chain(
            self.device_login_hook,
            self.device_login_hook_timeout_ms,
            self.device_login_hook_max_inflight,
        )
        .context("登录钩子配置无效")?;
        let heartbeat = chain(
            self.control_heartbeat_hook,
            self.control_heartbeat_hook_timeout_ms,
            self.control_heartbeat_hook_max_inflight,
        )
        .context("心跳钩子配置无效")?;
        let work = chain(
            self.work_connection_hook,
            self.work_connection_hook_timeout_ms,
            self.work_connection_hook_max_inflight,
        )
        .context("工作连接钩子配置无效")?;
        let register = chain(
            self.new_proxy_hook,
            self.new_proxy_hook_timeout_ms,
            self.new_proxy_hook_max_inflight,
        )
        .context("映射注册钩子配置无效")?;
        let close = chain(
            self.close_proxy_hook,
            self.close_proxy_hook_timeout_ms,
            self.close_proxy_hook_max_inflight,
        )
        .context("映射关闭钩子配置无效")?;
        let access = chain(
            self.new_user_connection_hook,
            self.new_user_connection_hook_timeout_ms,
            self.new_user_connection_hook_max_inflight,
        )
        .context("业务连接钩子配置无效")?;
        ServerHooks::new(login, heartbeat, work)
            .with_routes(register, close, access)
            .with_oidc_file(self.oidc_server_file.as_deref())
    }
}

fn chain(
    endpoints: Vec<SocketAddr>,
    timeout_ms: Option<u64>,
    max_inflight: Option<usize>,
) -> Result<HookChain> {
    HookChain::new(
        endpoints,
        Duration::from_millis(timeout_ms.unwrap_or(1000)),
        max_inflight.unwrap_or(32),
    )
}
