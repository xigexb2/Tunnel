//! SPA 与 Guard 管理接口。规则落地由部署侧 nftables 守护进程执行。

use crate::{Api, ApiError, auth, write_guard};
use axum::{
    Extension, Json, Router,
    extract::State as AppState,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use std::{net::IpAddr, sync::LazyLock, time::Instant};
use tunnel_authorization::Permission;
use tunnel_firewall::{Guard, GuardRule, KnockConfig, KnockRequest, KnockService, NftablesPolicy};
use tunnel_session::State;

static KNOCK: LazyLock<KnockService> = LazyLock::new(|| {
    KnockService::new(KnockConfig {
        service: String::from("tunnel-management"),
        secret: tunnel_pki::random_secret().into_bytes(),
        window: std::time::Duration::from_secs(30),
        lease: std::time::Duration::from_secs(300),
    })
    .expect("SPA 默认配置有效")
});
static GUARD: LazyLock<Guard> = LazyLock::new(Guard::default);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardInput {
    rule: GuardRule,
    source: IpAddr,
    #[serde(default)]
    aggregate_ipv6_64: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NftInput {
    policy: NftablesPolicy,
}

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/firewall/knock/issue", post(issue))
        .route("/api/v1/firewall/knock/verify", post(verify))
        .route("/api/v1/firewall/guard", post(inspect_guard))
        .route("/api/v1/firewall/nftables/render", post(render_nft))
}

async fn issue(
    AppState(state): AppState<Arc<State>>,
    Extension(crate::ClientIp(source)): Extension<crate::ClientIp>,
    headers: HeaderMap,
) -> Api {
    write_guard(&headers)?;
    let _account = auth(&state, &headers, Permission::Configure).await?;
    let request = KNOCK
        .issue(Instant::now(), tunnel_pki::now(), source)
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "SPA nonce 暂不可用"))?;
    Ok(Json(json!(request)))
}

async fn verify(
    Extension(crate::ClientIp(source)): Extension<crate::ClientIp>,
    Json(request): Json<KnockRequest>,
) -> Api {
    let lease = KNOCK
        .verify(&request, Instant::now(), tunnel_pki::now(), source)
        .map_err(|_| ApiError(StatusCode::FORBIDDEN, "SPA 敲门无效或已使用"))?;
    let lease_ms = lease.saturating_duration_since(Instant::now()).as_millis();
    let expires_at = tunnel_pki::now().saturating_add((lease_ms / 1_000) as i64);
    Ok(Json(json!({
        "allowed": true,
        "enforcement": "external_nftables",
        "source": source,
        "expires_at": expires_at,
        "lease_ms": lease_ms,
    })))
}

async fn inspect_guard(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<GuardInput>,
) -> Api {
    write_guard(&headers)?;
    let _account = auth(&state, &headers, Permission::Configure).await?;
    let decision = GUARD
        .inspect(
            &input.rule,
            input.source,
            input.aggregate_ipv6_64,
            Instant::now(),
        )
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "Guard 规则无效"))?;
    Ok(Json(json!({"decision":format!("{decision:?}")})))
}

async fn render_nft(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<NftInput>,
) -> Api {
    write_guard(&headers)?;
    let _account = auth(&state, &headers, Permission::Configure).await?;
    let script = input
        .policy
        .render()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "nftables 策略无效"))?;
    Ok(Json(json!({"script":script})))
}
