//! 设备控制、中继和业务访问共用 Web 监听的显式配置

use anyhow::{Context, Result};
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tunnel_gateway::WebHost;

/// 设备入口共用的 Web 监听地址及主机名
#[derive(clap::Args, Clone)]
pub(in crate::run) struct DeviceWebArgs {
    /// 使用双向 TLS 的设备 Web 共端口监听
    #[arg(long, requires = "device_web_host")]
    device_web: Option<SocketAddr>,
    /// 共端口唯一授权的域名或 IP
    #[arg(long, requires = "device_web")]
    device_web_host: Option<String>,
}

impl DeviceWebArgs {
    /// 返回应从动态业务端口中保留的共享监听
    pub(in crate::run) fn reserved_endpoints(&self) -> [(&'static str, Option<SocketAddr>); 1] {
        [("设备 Web 共端口", self.device_web)]
    }

    /// 绑定显式配置的设备 Web 共端口并解析唯一授权的主机名
    pub(in crate::run) async fn bind(self) -> Result<Option<(TcpListener, WebHost)>> {
        let Some((address, host)) = self.device_web.zip(self.device_web_host) else {
            return Ok(None);
        };
        let host = WebHost::parse(&host)?;
        let listener = TcpListener::bind(address)
            .await
            .context("绑定设备 Web 共端口")?;
        tracing::info!(%address, "设备 Web 共端口已启动");
        Ok(Some((listener, host)))
    }
}
