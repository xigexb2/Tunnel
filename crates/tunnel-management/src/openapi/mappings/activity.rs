//! 在用业务链路查询、限速和断开的管理契约。

use crate::openapi::{Access, array, object, parameter, path_uuid, reference};
use serde_json::{Value, json};
use tunnel_protocol::frame::MAX_UDP;

pub(super) fn register(document: &mut Value) {
    let kind = json!({"type":"string","enum":[
        "native_tcp","native_udp","public_http","public_https","public_tls","public_ws","public_wss",
        "stcp","sudp","xtcp_relay","xtcp_direct","tcp_mux","ssh"
    ]});
    let filters = [
        parameter(
            "page",
            "query",
            false,
            json!({"type":"integer","minimum":1,"default":1}),
        ),
        crate::openapi::page_size_parameter(),
        parameter(
            "keyword",
            "query",
            false,
            json!({"type":"string","maxLength":256}),
        ),
        parameter(
            "path",
            "query",
            false,
            json!({"type":"string","maxLength":512}),
        ),
        parameter(
            "endpoint_id",
            "query",
            false,
            json!({"type":"string","format":"uuid","description":"仅返回指定 Endpoint 承担的活动链路"}),
        ),
        parameter(
            "route_mode",
            "query",
            false,
            json!({"type":"string","enum":["endpoint_direct","server_relay"],"description":"仅返回已确认直连或服务端中继的 Endpoint 链路"}),
        ),
        parameter(
            "client",
            "query",
            false,
            json!({"type":"string","maxLength":128,"description":"客户端作为提供端或访问端参与的链路"}),
        ),
        parameter(
            "provider",
            "query",
            false,
            json!({"type":"string","maxLength":128}),
        ),
        parameter(
            "visitor",
            "query",
            false,
            json!({"type":"string","maxLength":128}),
        ),
        parameter("kind", "query", false, kind.clone()),
    ];
    let id = [path_uuid("id")];
    let mut list = Access::Read.operation(
        "listActiveLinks", "分页查询当前账号的活动链路", &filters, None,
        object(&["items","total","page","page_size","sampled_at"], json!({
            "items":array("ActiveLink"),"total":{"type":"integer","minimum":0},
            "page":{"type":"integer","minimum":1},"page_size":{"type":"integer","minimum":1,"maximum":100},
            "sampled_at":{"type":"integer","description":"采样时刻，Unix 毫秒"}
        })),
    );
    let mut detail = Access::Read.operation(
        "getActiveLink",
        "读取活动链路详情",
        &id,
        None,
        reference("ActiveLink"),
    );
    let mut disconnect = Access::Write.operation(
        "disconnectActiveLink",
        "断开指定活动链路",
        &id,
        None,
        object(&["closed"], json!({"closed":{"const":true}})),
    );
    let mut bandwidth = Access::Write.operation(
        "setActiveLinkBandwidth",
        "设置单条活动链路的双向限速",
        &id,
        Some(reference("ActiveLinkBandwidth")),
        reference("ActiveLink"),
    );
    list["description"] = json!("需要穿透映射查看权限。公开业务路由另需公网资源查看权限。");
    detail["description"] = list["description"].clone();
    disconnect["description"] = json!(
        "业务路由需要 public.manage，其他链路需要 mappings.edit。仅断开指定连接，业务映射仍可接入新连接。"
    );
    bandwidth["description"] = json!(
        "权限与断开操作相同。单链路附加上限受现有映射和设备限制。指定方向为 null 时恢复使用原有策略。"
    );
    bandwidth["responses"]["409"] = json!({
        "description":"链路正在断开，或当前链路不支持单独限速",
        "content":{"application/json":{"schema":reference("Error")}}
    });
    for operation in [&mut list, &mut detail, &mut disconnect, &mut bandwidth] {
        operation["security"] = json!([{"sessionCookie":[]}]);
    }
    document["paths"]["/active-links"] = json!({"get":list});
    let mut events = Access::Read.operation(
        "streamActiveLinks", "通过 SSE 推送当前账号的活动链路变化", &filters, None,
        json!({"type":"string","description":"text/event-stream，事件名为 active_links，数据为活动链路分页快照"}),
    );
    events["responses"]["200"]["content"] =
        json!({"text/event-stream":{"schema":{"type":"string"}}});
    events["security"] = json!([{"sessionCookie":[]}]);
    document["paths"]["/active-links/events"] = json!({"get":events});
    document["paths"]["/active-links/{id}"] = json!({"get":detail,"delete":disconnect});
    document["paths"]["/active-links/{id}/bandwidth"] = json!({"put":bandwidth});

    let schemas = &mut document["components"]["schemas"];
    let rate = object(
        &["bytes_per_second", "burst_bytes"],
        json!({
            "bytes_per_second":{"type":"integer","minimum":1,"maximum":1_u64<<40},
            "burst_bytes":{"type":"integer","minimum":MAX_UDP,"maximum":16<<20}
        }),
    );
    let rate = json!({"anyOf":[rate,{"type":"null"}]});
    schemas["ActiveLinkBandwidth"] = object(&[], json!({"ingress":rate,"egress":rate}));
    schemas["ActiveLink"] = object(
        &[
            "id",
            "path",
            "kind",
            "transport",
            "peer",
            "provider",
            "visitor",
            "started_at_ms",
            "last_activity_at_ms",
            "bytes_up",
            "bytes_down",
            "bandwidth",
            "public_route",
            "endpoint_id",
            "endpoint_path",
            "route_mode",
            "can_limit",
            "closing",
        ],
        json!({
            "id":{"type":"string","format":"uuid"},"path":{"type":"string"},"kind":kind,
            "transport":{"anyOf":[reference("RelayProtocol"),{"type":"null"}]},
            "peer":{"type":["string","null"]},"provider":{"type":["string","null"]},
            "visitor":{"type":["string","null"]},"started_at_ms":{"type":"integer"},
            "last_activity_at_ms":{"type":"integer"},
            "bytes_up":{"type":"integer","minimum":0},"bytes_down":{"type":"integer","minimum":0},
            "bandwidth":reference("ActiveLinkBandwidth"),
            "public_route":{"type":"boolean"},"endpoint_id":{"type":["string","null"],"format":"uuid"},
            "endpoint_path":{"type":["string","null"]},
            "route_mode":{"type":["string","null"],"enum":["endpoint_direct","server_relay",null]},
            "can_limit":{"type":"boolean"},"closing":{"type":"boolean"}
        }),
    );
}
