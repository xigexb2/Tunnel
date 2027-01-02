//! 公网监听共享套接字，接入时实时读取已启用的路由版本。

use super::{Api, ApiError, failure};
use axum::{Json, http::StatusCode};
use serde::Serialize;
use serde_json::{Value, json};
use tunnel_gateway::{PublicEndpoints, ServerHooks};
use tunnel_session::State;
use tunnel_storage::{
    PublicRoute, PublicRouteChange, PublicRouteConfig, SERVER_PROVIDER,
    configuration_history::{Operation, Phase},
};

/// 写事务、监听切换和会话撤销必须在同一任务推进，避免管理连接断开后只落库。
pub(super) async fn complete(operation: impl Future<Output = Api> + Send + 'static) -> Api {
    tokio::spawn(operation).await.map_err(failure)?
}

pub(super) fn require_listener_port(config: &PublicRouteConfig) -> Result<(), ApiError> {
    config
        .validate_listener_port()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "请从端口池选择业务监听端口"))
}

/// 只向管理端暴露预定义的校验和冲突原因，保留数据库内部错误的统一处理。
pub(crate) fn write_error(error: anyhow::Error) -> ApiError {
    if let Some(invalid) = error.downcast_ref::<tunnel_storage::WebProxyError>() {
        return ApiError(StatusCode::BAD_REQUEST, invalid.0);
    }
    if let Some(conflict) = error.downcast_ref::<tunnel_storage::PublicRouteConflict>() {
        return ApiError(StatusCode::CONFLICT, conflict.0);
    }
    failure(error)
}

pub(super) fn listen_error(error: anyhow::Error) -> ApiError {
    tracing::warn!(%error, "公网业务入口绑定失败");
    ApiError(
        StatusCode::CONFLICT,
        "无法绑定公网入口，请检查监听地址、端口占用和证书后重试",
    )
}

pub(super) fn release_error(error: anyhow::Error) -> ApiError {
    tracing::warn!(%error, "公网配置已保存，业务监听等待释放");
    ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "公网配置已保存，端口释放正在恢复，请刷新后确认",
    )
}

pub(super) fn response(change: PublicRouteChange) -> Json<Value> {
    #[derive(Serialize)]
    struct Saved {
        #[serde(flatten)]
        route: PublicRoute,
        operation_id: String,
    }
    Json(json!(Saved {
        route: change.route,
        operation_id: change.operation_id
    }))
}

pub(super) async fn finish(state: &State, endpoints: &PublicEndpoints, change: &PublicRouteChange) {
    if change.route.config.kind == tunnel_storage::PublicKind::Http {
        state.domain_certificates_changed.send_replace(());
    }
    if let Err(error) = confirm(state, endpoints, &change.operation(), false).await {
        tracing::warn!(operation = change.operation_id, %error, "公网路由确认记录等待恢复");
    }
}

pub async fn recover_public_configuration(
    state: &State,
    endpoints: &PublicEndpoints,
) -> anyhow::Result<()> {
    let _guard = state.mapping_gate.write().await;
    loop {
        let events = state.db.pending_public_routes().await?;
        if events.is_empty() {
            return Ok(());
        }
        for event in events {
            confirm(state, endpoints, &event.operation(), true).await?;
        }
    }
}

async fn confirm(
    state: &State,
    endpoints: &PublicEndpoints,
    operation: &Operation<'_>,
    recovering: bool,
) -> anyhow::Result<()> {
    let current = state
        .db
        .public_route(operation.owner, operation.resource)
        .await?;
    let (phase, reason) = match current {
        None if operation.action == "delete" => (Phase::PlatformApplied, "gateway_removed"),
        None => (Phase::Superseded, "public_route_removed"),
        Some(route) if route.revision > operation.revision => (Phase::Superseded, "newer_revision"),
        Some(route) if route.revision == operation.revision && operation.action != "delete" => {
            if !route.config.enabled {
                (Phase::PlatformApplied, "gateway_disabled")
            } else if !route.config.ingress_endpoints.is_empty()
                && state
                    .db
                    .public_socket_ports_permitted(&route.owner, &route.config)
                    .await?
            {
                // 平台接管后由控制连接异步下发。实际就绪以端点的短期监听回执为准。
                (Phase::PlatformApplied, "endpoint_ingress_configured")
            } else if endpoints.listens_route(&route.config)
                && route.config.ingress_endpoints.is_empty()
                && state
                    .db
                    .public_socket_ports_permitted(&route.owner, &route.config)
                    .await?
                // 重启恢复时重新核验当前证书，避免仅凭共享端口监听就标记为已生效。
                && (!recovering || !route.config.requires_certificate()
                    || super::web_ports::validate_domain(state, &route.owner, &route.config.host, true)
                        .await.is_ok())
            {
                (Phase::PlatformApplied, "gateway_listening")
            } else {
                (Phase::Failed, "public_listener_unavailable")
            }
        }
        Some(_) => (Phase::Failed, "gateway_snapshot_unavailable"),
    };
    state
        .db
        .record_configuration_event(operation, phase, "", reason)
        .await
}

pub(super) async fn register_route(
    state: &State,
    hooks: &ServerHooks,
    owner: &str,
    config: &mut PublicRouteConfig,
) -> Result<(), ApiError> {
    if !hooks.register_mapping_enabled() {
        return Ok(());
    }
    config.normalize().map_err(write_error)?;
    for (provider, _) in config.members() {
        // 直连目标没有客户端身份，但仍须经过同一条路由注册策略。
        if provider == SERVER_PROVIDER {
            continue;
        }
        if !state
            .db
            .owns_native_client(owner, provider)
            .await
            .map_err(failure)?
        {
            return Err(ApiError(StatusCode::BAD_REQUEST, "请选择本账号的提供端"));
        }
    }
    hooks
        .register_public_mapping(state, owner, config)
        .await
        .map_err(|_| ApiError(StatusCode::UNPROCESSABLE_ENTITY, "映射未通过注册策略"))
}

pub(super) fn requires_revocation(previous: &PublicRoute, current: &PublicRoute) -> bool {
    let (before, after) = (&previous.config, &current.config);
    // 标识、权限或成员改变时撤销存量流。单目标地址和改写头更新允许旧连接排空。
    !after.enabled
        || before.host != after.host
        || before.kind != after.kind
        || before.path != after.path
        || before.listen_port != after.listen_port
        || before.ingress_endpoints != after.ingress_endpoints
        || before.endpoint_protocol != after.endpoint_protocol
        || before.web_tls != after.web_tls
        || before.web_http3 != after.web_http3
        || before.username != after.username
        || before.route_user != after.route_user
        || before.provider != after.provider
        || before.backends != after.backends
        || (!after.backends.is_empty() && before.target != after.target)
        || before.force_https != after.force_https
        || before.connect_passthrough != after.connect_passthrough
        || before.proxy_protocol != after.proxy_protocol
        || previous.password_hash != current.password_hash
}
