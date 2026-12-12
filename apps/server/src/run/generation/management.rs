//! 组装访问端公开地址，并加载管理 API 的来源识别、授权及安全配置。
//!
//! author: xigexb
//! data: 2026-12-12T13:48:48+08:00
//! since: 0.0.2

use anyhow::{Context, Result};
use axum::{Extension, Router};
use std::{net::Ipv6Addr, sync::Arc};
use tunnel_management as admin;
use tunnel_session::State;

/// 从网关实际监听端口与部署主机名生成访问者公开地址。
pub(super) fn visitor_gateway(host: &str, port: u16) -> admin::VisitorGateway {
    let host = if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    admin::VisitorGateway(format!("wss://{host}:{port}"))
}

/// 在监听器上线前加载持久化策略，并按现有顺序接入管理台请求链。
pub(super) async fn apply_settings(router: Router, state: &Arc<State>) -> Result<Router> {
    let security_policy = admin::SecurityPolicy::open(state)
        .await
        .context("加载管理入口安全策略")?;
    let login_ip_bans = admin::LoginIpBans::open(
        state,
        security_policy.settings().await.max_ip_locks as usize,
    )
    .await
    .context("加载管理入口 IP 封禁记录")?;
    let role_permissions = admin::RolePermissions::open(state)
        .await
        .context("加载管理台角色授权")?;
    let appearance = admin::Appearance::open(state)
        .await
        .context("加载管理台外观设置")?;
    Ok(admin::ClientIp::attach(router)
        .layer(Extension(login_ip_bans))
        .layer(Extension(security_policy))
        .layer(Extension(appearance))
        .layer(Extension(role_permissions)))
}
