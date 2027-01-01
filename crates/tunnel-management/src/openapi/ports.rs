//! 描述端口池、端口组和可分配端口的管理契约。

use super::{Access, array, nullable, object, parameter, path_uuid, reference, uuid_schema};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let port = json!({"type":"integer","minimum":1,"maximum":65535});
    let batch =
        json!({"type":"array","items":port,"minItems":1,"maxItems":2048,"uniqueItems":true});
    let flag = |field: &str| object(&[field], json!({(field):{"type":"boolean"}}));
    let count = object(&["count"], json!({"count":{"type":"integer","minimum":0}}));
    let group = [path_uuid("id")];

    let paths = &mut document["paths"];
    paths["/route-ingresses/ports"] = json!({
        "get":Access::Read.operation("routeIngressPorts","读取当前账号可见的 WS/WSS 入口端口",&[],None,object(
            &["ws","wss"],json!({"ws":{"type":"array","items":port},"wss":{"type":"array","items":port}})
        ))
    });
    paths["/port-resources"] = json!({
        "get":Access::AdminRead.operation("portResources","读取端口池及授权范围",&[],None,reference("PortResources"))
    });
    paths["/port-resources/groups"] = json!({
        "post":Access::AdminWrite.operation("createPortGroup","创建端口授权组",&[],Some(reference("PortGroupInput")),reference("PortGroup"))
    });
    paths["/port-resources/groups/{id}"] = json!({
        "put":Access::AdminWrite.operation("updatePortGroup","更新端口授权组",&group,Some(reference("PortGroupInput")),flag("updated")),
        "delete":Access::AdminWrite.operation("deletePortGroup","删除空的端口授权组",&group,None,flag("deleted"))
    });
    paths["/port-resources/groups/{id}"]["delete"]["responses"]["409"]["description"] =
        json!("端口组仍关联端口，请先移走或删除组内端口");
    paths["/port-resources/entries"] = json!({
        "get":Access::AdminRead.operation("listPortEntries","分页读取端口池条目",&[
            parameter("page","query",false,json!({"type":"integer","minimum":1,"default":1})),
            super::page_size_parameter(),
            parameter("group_id","query",false,json!({"type":"string","maxLength":36})),
            parameter("endpoint_id","query",false,json!({"type":"string","maxLength":36,"description":"入口端点编号，留空表示全部端点"})),
            parameter("port","query",false,json!({"type":"string","pattern":"^[0-9]{0,5}$","description":"端口号码筛选"})),
            parameter("keyword","query",false,json!({"type":"string","maxLength":100,"description":"搜索端口号、端口组或登记状态"})),
            parameter("status","query",false,json!({"type":"string","enum":["enabled","disabled","group_disabled"]})),
            parameter("occupation","query",false,json!({"type":"string","enum":["available","allocated","used","occupied","tcp","udp","free"],"description":"端口实际状态筛选。allocated 表示已分配给穿透业务但尚未由 Tunnel 监听，used 表示 Tunnel 正在监听，occupied 表示被其他程序占用"}))
        ],None,reference("PortResourcesPage")),
        "post":Access::AdminWrite.operation("addPortEntries","向指定端口组批量添加端口",&[],Some(object(
            &["group_id","ports"],json!({"group_id":uuid_schema(),"ports":{
                "type":"array","items":port,"minItems":1,"maxItems":65535,"uniqueItems":true
            }})
        )),count.clone()),
        "patch":Access::AdminWrite.operation("updatePortEntries","批量变更端口所属组或启用状态",&[],Some(object(
            &["ports"],json!({"ports":batch,"group_id":{"anyOf":[uuid_schema(),{"type":"null"}]},"enabled":nullable("boolean")})
        )),count.clone()),
        "delete":Access::AdminWrite.operation("deletePortEntries","批量删除端口条目",&[],Some(object(
            &["ports"],json!({"ports":batch})
        )),count)
    });
    paths["/port-resources/entries/{port}/test"] = json!({
        "get":Access::AdminRead.operation("testPortEntry","重新检测已登记端口的实际可用性",&[
            parameter("port","path",true,port.clone())
        ],None,reference("PortEntry"))
    });
    paths["/port-resources/available"] = json!({
        "get":Access::Read.operation("availablePorts","查询当前提供端可分配的业务端口",&[
            parameter("provider","query",true,reference("MappingProvider")),
            parameter("kind","query",true,json!({"type":"string","enum":["tcp","udp"]})),
            parameter("include_policy","query",false,json!({"type":"boolean","default":false}))
        ],None,json!({"oneOf":[array("PortAvailability"),object(
            &["ports","required"],json!({"ports":array("PortAvailability"),"required":{"type":"boolean"}})
        )]}))
    });

    let schemas = &mut document["components"]["schemas"];
    schemas["PortGroupInput"] = object(
        &["name", "enabled", "scope"],
        json!({
            "name":{"type":"string"},"enabled":{"type":"boolean"},
            "scope":{"enum":["global","account","provider"]},
            "assignee":{"type":"string","default":"","description":"按授权范围填写账号名或提供端 ID，全局范围留空"},
            "endpoint_id":{"type":["string","null"],"maxLength":36,"description":"入口端点编号，留空表示服务端"}
        }),
    );
    schemas["PortGroup"] = json!({"allOf":[reference("PortGroupInput"),object(
        &["id","assignee"],json!({"id":uuid_schema(),"assignee":{"type":"string"}})
    )]});
    schemas["PortEntry"] = object(
        &[
            "port",
            "group_id",
            "group_name",
            "enabled",
            "group_enabled",
            "tcp_allocated",
            "udp_allocated",
            "usage",
            "tcp_usage",
            "udp_usage",
        ],
        json!({
            "port":port,"group_id":uuid_schema(),"group_name":{"type":"string"},
            "enabled":{"type":"boolean"},"group_enabled":{"type":"boolean"},
            "tcp_allocated":{"type":"boolean"},"udp_allocated":{"type":"boolean"},
            "usage":reference("PortUsage"),"tcp_usage":reference("PortUsage"),
            "udp_usage":{"anyOf":[reference("PortUsage"),{"type":"null"}]},
            "endpoint_id":{"type":["string","null"],"maxLength":36}
        }),
    );
    schemas["PortUsage"] = json!({"type":"string","enum":["available","allocated","used","occupied"],"description":"端口实际状态。available 表示未分配且可绑定，allocated 表示已分配给穿透业务但尚未监听，used 表示 Tunnel 正在监听，occupied 表示被其他程序占用"});
    schemas["PortAvailability"] = object(
        &["port", "group_name", "endpoint_id"],
        json!({
            "port":port,"group_name":{"type":"string"},"endpoint_id":{"type":["string","null"],"maxLength":36}
        }),
    );
    schemas["PortProvider"] = object(
        &["id", "owner", "label"],
        json!({
            "id":uuid_schema(),"owner":{"type":"string"},"label":{"type":"string"}
        }),
    );
    schemas["PortResources"] = object(
        &[
            "groups",
            "entries",
            "required",
            "providers",
            "allowed_ranges",
            "probe_interval_seconds",
        ],
        json!({
            "groups":array("PortGroup"),"entries":array("PortEntry"),"required":{"type":"boolean"},"providers":array("PortProvider"),
            "probe_interval_seconds":{"type":"integer","description":"服务端定时探测间隔（秒）"},
            "allowed_ranges":{
                "type":"array","description":"原生映射与共享业务入口允许的端口闭区间，入口未启用时为空",
                "items":{"type":"array","items":port,"minItems":2,"maxItems":2}
            }
        }),
    );
    schemas["PortResourcesPage"] = json!({"allOf":[reference("PortResources"),object(
        &["page","page_size","total"],json!({
            "page":{"type":"integer","minimum":1},"page_size":{"type":"integer","minimum":1,"maximum":100},
            "total":{"type":"integer","minimum":0}
        })
    )]});
}
