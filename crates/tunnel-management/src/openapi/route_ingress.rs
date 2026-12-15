//! WebSocket 路由入口、URL 路径和多目标配置。

use super::{Access, array, error, object, parameter, path_uuid, reference, uuid_schema};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let schema = &mut document["components"]["schemas"];
    schema["RouteIngressInput"] = object(
        &["label", "host", "kind", "port"],
        json!({
            "label":{"type":"string","minLength":1,"maxLength":120}, "host":{"type":"string"},
            "kind":{"type":"string","enum":["ws","wss"]},
            "port":{"type":"integer","minimum":1,"maximum":65535,"description":"选择端口池中的共享 TCP 端口，首条路径启用时开始监听。"}
        }),
    );
    let revision = json!({"type":"integer","minimum":1});
    let metadata = object(
        &["id", "revision"],
        json!({"id":uuid_schema(),"revision":revision}),
    );
    schema["RouteIngress"] = json!({"allOf":[reference("RouteIngressInput"),metadata]});
    schema["RouteSocketTarget"] = object(
        &["provider", "target", "protocol"],
        json!({
            "provider":reference("MappingProvider"),
            "target":{"type":"string","description":"主机和端口。直连时由服务器解析域名，其余由所选客户端解析。"},
            "protocol":{"type":"string","enum":["tcp","udp"]}
        }),
    );
    let direct = json!({"properties":{"provider":{"const":tunnel_storage::SERVER_PROVIDER}}});
    schema["RoutePathInput"] = object(
        &["label", "path", "enabled", "targets"],
        json!({
            "label":{"type":"string"},"path":{"type":"string"},"enabled":{"type":"boolean"},
            "health_check":{"anyOf":[reference("RouteHealthCheck"),{"type":"null"}],
                "description":"路径更新时，省略保留现有检查，传 null 移除。所有目标须使用一致的传输协议才能共用检查。"},
            "targets":{"type":"array","items":reference("RouteSocketTarget"),"minItems":1,"maxItems":8,
                "if":{"contains":direct},"then":{"items":direct}}
        }),
    );
    schema["RoutePathInput"]["allOf"] = json!([reference("RouteTargetHealthPolicy")]);
    schema["RoutePath"] = json!({"allOf":[reference("RoutePathInput"),metadata,
    object(&["listening","health","health_check"],json!({
        "listening":{"type":"boolean"},"health":reference("RouteHealth"),
        "targets":{"type":"array","items":object(&["online","health"],json!({
            "online":{"type":"boolean","description":"服务器直连恒为 true，目标可用性由 health 表示。"},
            "health":reference("RouteHealth")
        }))}
    }))]});

    let revision_input = object(&["revision"], json!({"revision":revision}));
    let update = |name| json!({"allOf":[reference(name),revision_input]});
    let removed = object(&["deleted"], json!({"deleted":{"type":"boolean"}}));
    let id = path_uuid("id");
    let path_id = path_uuid("path_id");
    let query = parameter("revision", "query", true, revision);
    let paths = &mut document["paths"];
    paths["/route-ingresses"] = json!({
        "get":Access::Read.operation("routeIngresses","列出路由穿透入口",&[],None,array("RouteIngress")),
        "post":Access::Write.operation("createRouteIngress","创建路由穿透入口",&[],Some(reference("RouteIngressInput")),reference("RouteIngress"))
    });
    paths["/route-ingresses/{id}"] = json!({
        "put":Access::Write.operation("updateRouteIngress","更新入口，已有路径时仅允许修改名称和端口",std::slice::from_ref(&id),Some(update("RouteIngressInput")),reference("RouteIngress")),
        "delete":Access::Write.operation("deleteRouteIngress","删除空的路由穿透入口",&[id.clone(),query.clone()],None,removed.clone())
    });
    paths["/route-ingresses/{id}/paths"] = json!({
        "get":Access::Read.operation("routeIngressPaths","列出入口的 URL 路径",std::slice::from_ref(&id),None,array("RoutePath")),
        "post":Access::Write.operation("createRouteIngressPath","创建 URL 路径及转发目标",std::slice::from_ref(&id),Some(reference("RoutePathInput")),reference("RoutePath"))
    });
    paths["/route-ingresses/{id}/paths/{path_id}"] = json!({
        "put":Access::Write.operation("updateRouteIngressPath","更新 URL 路径及转发目标",&[id.clone(),path_id.clone()],Some(update("RoutePathInput")),reference("RoutePath")),
        "delete":Access::Write.operation("deleteRouteIngressPath","删除 URL 路径",&[id,path_id,query],None,removed)
    });
    for (path, method) in [
        ("/route-ingresses/{id}", "put"),
        ("/route-ingresses/{id}/paths/{path_id}", "put"),
        ("/route-ingresses/{id}/paths/{path_id}", "delete"),
    ] {
        paths[path][method]["responses"]["503"] = error("配置已保存，旧监听端口释放待确认");
    }
}
