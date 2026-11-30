//! 提供只读业务协议目录，入口状态来自当前服务端配置

use super::{Api, auth};
use axum::{Extension, Json, Router, extract::State as AppState, http::HeaderMap, routing::get};
use serde::Serialize;
use serde_json::json;
use std::sync::{Arc, atomic::Ordering};
use tunnel_authorization::Permission;
use tunnel_gateway::{NativeIngress, PublicEndpoints};
use tunnel_protocol::{Kind, PrivateKind};
use tunnel_session::State;

#[derive(Serialize)]
struct Entry<'a> {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    ingresses: &'a [Ingress],
}

#[derive(Serialize)]
struct Ingress {
    name: &'static str,
    enabled: bool,
}

impl Ingress {
    const fn new(name: &'static str, enabled: bool) -> Self {
        Self { name, enabled }
    }
}

pub(super) fn router() -> Router<Arc<State>> {
    Router::new().route("/api/v1/protocol-catalog", get(list))
}

async fn list(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(public): Extension<PublicEndpoints>,
    headers: HeaderMap,
) -> Api {
    auth(&state, &headers, Permission::Read).await?;
    // 目录展示服务端入口可用性，单条映射仍需满足资源与设备权限
    let native_or_wss = [
        Ingress::new("原生端口", native.config().is_some()),
        Ingress::new("WSS 路径", true),
    ];
    let http = [
        Ingress::new("HTTP 域名", public.http.is_some()),
        Ingress::new("HTTPS 终止", public.https_terminate.is_some()),
    ];
    let https = [Ingress::new("HTTPS 透传", public.https.is_some())];
    let tcpmux = [Ingress::new("HTTP CONNECT", public.tcpmux.is_some())];
    let private = [Ingress::new("授权中继", true)];
    let xtcp = [
        Ingress::new("P2P 直连探测", state.p2p_enabled.load(Ordering::Acquire)),
        Ingress::new("授权中继", true),
    ];
    Ok(Json(json!([
        Entry {
            id: Kind::Tcp.name(),
            name: "TCP",
            description: "转发 TCP 字节流，可用于 SSH、数据库等固定内网目标",
            ingresses: &native_or_wss,
        },
        Entry {
            id: Kind::Udp.name(),
            name: "UDP",
            description: "保留数据报边界，原生入口还可按请求设置响应次数与超时",
            ingresses: &native_or_wss,
        },
        Entry {
            id: "http",
            name: "HTTP",
            description: "按域名与路径选择内网服务。启用 HTTPS 终止后可由网关处理 TLS",
            ingresses: &http,
        },
        Entry {
            id: "https",
            name: "HTTPS",
            description: "按 TLS SNI 选择内网服务，由目标服务处理 TLS",
            ingresses: &https,
        },
        Entry {
            id: "tcpmux",
            name: "TCPMUX",
            description: "通过 HTTP CONNECT 请求的目标主机名选择固定内网服务",
            ingresses: &tcpmux,
        },
        Entry {
            id: PrivateKind::Stcp.name(),
            name: "STCP",
            description: "仅授权访问端可建立私有 TCP 连接",
            ingresses: &private,
        },
        Entry {
            id: PrivateKind::Sudp.name(),
            name: "SUDP",
            description: "仅授权访问端可转发私有 UDP 数据报",
            ingresses: &private,
        },
        Entry {
            id: PrivateKind::Xtcp.name(),
            name: "XTCP",
            description: "授权访问端优先协商直连，直连不可用时可回退至中继",
            ingresses: &xtcp,
        },
    ])))
}
