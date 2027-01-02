//! Endpoint 运行时，复用客户端的 PQC 控制会话和托管访问监听器。

use anyhow::{Context, Result};
use std::sync::Arc;
use tokio::{
    select, signal,
    sync::{mpsc, watch},
};
use tunnel_client_runtime as forward;
use tunnel_client_runtime::operations::ConnectionPhase;
use tunnel_device_identity::Config as IdentityConfig;
use tunnel_protocol::device_profile::ENDPOINT_ROLE;

/// 初始化 Endpoint 身份并持续接收服务端下发的入口租约。
pub async fn run(
    config: IdentityConfig,
    gateway: crate::config::Gateway,
    relay: Option<forward::RelayOptions>,
    mqtt: Option<forward::MqttOptions>,
) -> Result<()> {
    tokio::fs::create_dir_all(&config.directory)
        .await
        .context("创建 Endpoint 数据目录")?;
    let log_directory = config.directory.join("logs");
    tokio::fs::create_dir_all(&log_directory)
        .await
        .context("创建 Endpoint 日志目录")?;
    let active = config
        .ensure_identity()
        .await
        .context("初始化 Endpoint PQC 身份")?;
    let (identity, _) = watch::channel(Arc::new(active));
    let (phase, _) = watch::channel(ConnectionPhase::Connecting);
    let (runtime, _) = watch::channel(None);
    let (_applied_sender, applied) = mpsc::channel(16);
    let (ingress_config, ingress_configs) = mpsc::channel(8);
    let (ingress_applied, ingress_acknowledgements) = mpsc::channel(8);
    let (port_status, port_status_reports) = mpsc::channel(16);
    let ingress_task = tokio::spawn(crate::ingress::run(
        ingress_configs,
        ingress_applied,
        Some(port_status),
        gateway,
        identity.subscribe(),
    ));
    let (logs, archive) = forward::DeviceLogCapture::open(log_directory);
    let profile = tunnel_transport::local_device_profile_with_role(Some(ENDPOINT_ROLE)).await;
    let service = forward::serve_monitored_with_profile(
        config,
        identity,
        relay,
        mqtt,
        forward::DeviceExtensionsChannel {
            config: runtime,
            applied,
            logs: logs.clone(),
            ingress: Some(forward::EndpointIngressChannel {
                config: ingress_config,
                applied: ingress_acknowledgements,
                status: port_status_reports,
            }),
        },
        phase,
        None,
        Some(profile),
    );
    let result = select! {
        result = service => result,
        _ = shutdown_signal() => Ok(()),
    };
    drop(logs);
    archive.finish().await;
    ingress_task.abort();
    let _ = ingress_task.await;
    result
}

/// 统一处理 Ctrl-C 和 Unix SIGTERM，确保监听租约随控制任务取消而释放。
async fn shutdown_signal() {
    let ctrl_c = signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("创建 SIGTERM 监听器失败");
        select! {
            _ = ctrl_c => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
}
