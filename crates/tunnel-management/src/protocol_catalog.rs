//! 提供业务协议目录与管理员展示标签，入口状态直接读取运行配置

use super::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, put},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::{Arc, atomic::Ordering};
use tunnel_authorization::Permission;
use tunnel_gateway::{NativeIngress, PublicEndpoints};
use tunnel_protocol::{Kind, PrivateKind};
use tunnel_session::{State, history::now_ms};
use tunnel_storage::protocol_catalog::{ProtocolId, ProtocolLabel};

#[derive(Serialize)]
struct Entry<'a> {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    ingresses: &'a [Ingress],
}

#[derive(Serialize)]
struct DisplayEntry<'a> {
    #[serde(flatten)]
    entry: Entry<'a>,
    display_name: &'a str,
    label_override: Option<&'a ProtocolLabel>,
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
    Router::new()
        .route("/api/v1/protocol-catalog", get(list))
        .route(
            "/api/v1/protocol-catalog/{id}/label",
            put(save_label).delete(reset_label),
        )
        .layer(DefaultBodyLimit::max(2048))
}

async fn list(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(public): Extension<PublicEndpoints>,
    headers: HeaderMap,
) -> Api {
    auth(&state, &headers, Permission::Read).await?;
    let labels = state.db.protocol_labels().await.map_err(failure)?;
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
    let tcpmux = [Ingress::new(
        "HTTP CONNECT 业务端口",
        native.config().is_some(),
    )];
    let private = [Ingress::new("授权中继", true)];
    let xtcp = [
        Ingress::new("P2P 直连探测", state.p2p_enabled.load(Ordering::Acquire)),
        Ingress::new("授权中继", true),
    ];
    let entries = [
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
    ];
    let items = entries.map(|entry| {
        let label_override = labels.get(entry.id);
        let display_name = label_override
            .and_then(ProtocolLabel::active_name)
            .unwrap_or(entry.name);
        DisplayEntry {
            entry,
            display_name,
            label_override,
        }
    });
    Ok(Json(json!(items)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LabelInput {
    label: String,
    enabled: bool,
}

fn protocol_id(id: &str) -> Result<ProtocolId, ApiError> {
    ProtocolId::parse(id).ok_or(ApiError(StatusCode::NOT_FOUND, "原生协议不存在"))
}

async fn save_label(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<LabelInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Maintenance).await?;
    let id = protocol_id(&id)?;
    let label = ProtocolLabel::new(&input.label, input.enabled).ok_or(ApiError(
        StatusCode::BAD_REQUEST,
        "展示标签须包含 1 至 60 个字符且不能包含控制字符",
    ))?;
    state
        .db
        .save_protocol_label(id, &label, &account.username, now_ms())
        .await
        .map_err(failure)?;
    Ok(Json(json!(label)))
}

async fn reset_label(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Maintenance).await?;
    let id = protocol_id(&id)?;
    state
        .db
        .reset_protocol_label(id, &account.username, now_ms())
        .await
        .map_err(failure)?;
    Ok(Json(json!({ "label_override": null })))
}
