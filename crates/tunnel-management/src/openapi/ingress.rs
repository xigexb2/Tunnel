//! 描述公网域名、路由和监听运行态的管理契约。

use super::{Access, array, error, nullable, object, parameter, path_uuid, reference, uuid_schema};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let host = [parameter(
        "host",
        "path",
        true,
        json!({"type":"string","description":"已注册的域名或通配域名"}),
    )];
    let route_id = [path_uuid("id")];
    let password = json!({"type":["string","null"],"format":"password","writeOnly":true});
    let mut create_route = Access::Write.operation(
        "createPublicRoute",
        "注册公网业务路由",
        &[],
        Some(object(
            &["config"],
            json!({"config":reference("PublicRouteConfig"),"password":password}),
        )),
        reference("PublicRouteSaved"),
    );
    let mut update_route = Access::Write.operation(
        "updatePublicRoute",
        "按版本更新公网业务路由",
        &route_id,
        Some(object(
            &["config", "revision"],
            json!({"config":reference("PublicRouteConfig"),"password":password,
                "revision":{"type":"integer","format":"int64"}}),
        )),
        reference("PublicRouteSaved"),
    );
    update_route["description"] =
        json!("需要资源配置权限。认证用户名保持原值时可省略密码，沿用当前密码。");
    for change in [&mut create_route, &mut update_route] {
        change["responses"]["422"] = error("映射未通过注册钩子");
        change["responses"]["429"] = error("密码哈希计算额度暂时已满");
    }
    update_route["responses"]["503"] = error("配置已保存，公网入口端口释放待确认");

    let mut delete_route = Access::Write.operation(
        "deletePublicRoute","删除公网路由并撤销存量流",&route_id,None,object(
            &["deleted","operation_id","revision"],json!({
                "deleted":{"type":"boolean"},"operation_id":uuid_schema(),"revision":{"type":"integer","format":"int64"}
            })
        )
    );
    delete_route["responses"]["503"] = error("路由已删除，公网入口端口释放待确认");

    let paths = &mut document["paths"];
    paths["/public-domains"] = json!({
        "get":Access::Read.operation("listPublicDomains","读取授权的公网域名",&[],None,array("PublicDomain")),
        "post":Access::AdminWrite.operation("createPublicDomain","为指定账号注册公网域名",&[],Some(object(
            &["host"],json!({"host":{"type":"string"},"owner":{"type":["string","null"],"description":"省略时使用当前管理员账号"}})
        )),reference("PublicDomain"))
    });
    paths["/public-domains/{host}"] = json!({
        "put":Access::AdminWrite.operation("updatePublicDomain","修改未关联证书或路由的公网域名",&host,Some(object(
            &["host"],json!({"host":{"type":"string"},"owner":{"type":["string","null"]}})
        )),reference("PublicDomain")),
        "delete":Access::AdminWrite.operation("deletePublicDomain","删除域名登记",&host,None,object(
            &["deleted"],json!({"deleted":{"type":"boolean"}})
        ))
    });
    paths["/public-domains/{host}/certificate"] = json!({
        "put":Access::AdminWrite.operation("uploadPublicDomainCertificate","校验并保存域名 TLS 证书",&host,Some(object(
            &["certificate_pem","private_key_pem"],json!({
               "certificate_pem":{"type":"string","maxLength":49152},
               "private_key_pem":{"type":"string","maxLength":16384,"writeOnly":true}
            })
        )),reference("PublicDomainCertificate")),
        "delete":Access::AdminWrite.operation("deletePublicDomainCertificate","删除域名 TLS 证书",&host,None,object(
            &["deleted"],json!({"deleted":{"type":"boolean"}})
        ))
    });
    paths["/public-routes"] = json!({
        "get":Access::Read.operation("listPublicRoutes","读取公网路由、监听和运行态",&[],None,reference("PublicRoutes")),
        "post":create_route
    });
    paths["/public-routes/ports"] = json!({
        "get":Access::Read.operation("listPublicWebPorts","读取当前账号可选的 Web 和 TCPMUX 业务端口",&[],None,array("PublicWebPort"))
    });
    paths["/public-routes/{id}"] = json!({"put":update_route,"delete":delete_route});

    let schemas = &mut document["components"]["schemas"];
    public_schemas(schemas);
}

fn public_schemas(schemas: &mut Value) {
    let headers = json!({"type":"object","additionalProperties":{"type":"string"}});
    schemas["PublicDomain"] = object(
        &["host", "owner", "certificate"],
        json!({
            "host":{"type":"string"},"owner":{"type":"string"},
            "certificate":{"anyOf":[reference("PublicDomainCertificate"),{"type":"null"}]}
        }),
    );
    schemas["PublicDomainCertificate"] = object(
        &["resource_id", "fingerprint", "expires_at", "uploaded_at"],
        json!({
            "resource_id":{"type":"string"},"fingerprint":{"type":"string"},
            "expires_at":{"type":"integer","format":"int64"},"uploaded_at":{"type":"integer","format":"int64"}
        }),
    );
    schemas["RouteBackend"] = object(
        &["provider", "target"],
        json!({
            "provider":uuid_schema(),"target":{"type":"string","description":"包含端口的目标套接字地址"}
        }),
    );
    schemas["RouteHealthCheck"] = object(
        &[
            "kind",
            "interval_seconds",
            "timeout_seconds",
            "failure_threshold",
        ],
        json!({
            "kind":{"enum":["tcp","http"]},"interval_seconds":{"type":"integer","minimum":1,"maximum":3600},
            "timeout_seconds":{"type":"integer","minimum":1,"maximum":30,"description":"不得超过探测间隔"},
            "failure_threshold":{"type":"integer","minimum":1,"maximum":20},
            "path":{"type":["string","null"],"maxLength":512},"headers":headers
        }),
    );
    schemas["RouteHealth"] = object(
        &[
            "status",
            "checked_at_ms",
            "consecutive_failures",
            "reason",
            "http_status",
        ],
        json!({
            "status":{"type":"string"},"checked_at_ms":nullable("integer"),"consecutive_failures":{"type":"integer","minimum":0},
            "reason":nullable("string"),"http_status":nullable("integer")
        }),
    );
    schemas["RouteMember"] = json!({"allOf":[reference("RouteBackend"),object(
        &["online","health"],json!({"online":{"type":"boolean"},"health":{"anyOf":[reference("RouteHealth"),{"type":"null"}]}})
    )]});
    schemas["PublicRouteConfig"] = object(
        &["label", "host", "kind", "provider", "target", "enabled"],
        json!({
            "label":{"type":"string"},"host":{"type":"string"},"kind":{"enum":["http","https","tcpmux","ws","wss"]},
            "provider":uuid_schema(),"target":{"type":"string"},"enabled":{"type":"boolean"},
            "port":{"type":"integer","minimum":1,"maximum":65535},
            "listen_port":{"type":"integer","minimum":1,"maximum":65535,"description":"Web 反向代理和 TCPMUX 必须从端口池选择业务监听端口。"},
            "web_tls":{"type":"boolean","default":false,"description":"启用 HTTPS/WSS，需要有效业务证书"},
            "web_http3":{"type":"boolean","default":false,"description":"HTTPS 路由同时使用同号 UDP 监听 HTTP/3"},
            "targets":{"type":"array","minItems":1,"maxItems":8,"items":object(
                &["provider","target","protocol"],
                json!({"provider":uuid_schema(),"target":{"type":"string"},"protocol":{"enum":["tcp","udp"]}})
            )},
            "path":{"type":"string","default":"/"},"username":nullable("string"),"route_user":nullable("string"),
            "request_header_rules":{"type":"array","items":reference("HttpHeaderRule"),"maxItems":24},
            "response_header_rules":{"type":"array","items":reference("HttpHeaderRule"),"maxItems":24},
            "force_https":{"type":"boolean","default":false},"connect_passthrough":{"type":"boolean","default":false},
            "proxy_protocol":{"enum":["v2",null]},"relay_protocol":{"enum":["tcp","kcp","quic","websocket","wss","mqtt",null]},
            "relay_compression":nullable("boolean"),"health_check":{"anyOf":[reference("RouteHealthCheck"),{"type":"null"}]},
            "backends":{"type":"array","items":reference("RouteBackend"),"maxItems":7}
        }),
    );
    schemas["PublicRouteConfig"]["if"] = json!({
        "properties":{"kind":{"enum":["http","tcpmux"]}},
        "required":["kind"]
    });
    schemas["PublicRouteConfig"]["then"] = json!({"required":["listen_port"]});
    schemas["PublicWebPort"] = object(
        &["port", "http", "https", "http3", "tcpmux"],
        json!({"port":{"type":"integer","minimum":1,"maximum":65535},"http":{"type":"boolean"},
            "https":{"type":"boolean"},"http3":{"type":"boolean"},"tcpmux":{"type":"boolean"}}),
    );
    schemas["PublicRoute"] = object(
        &["id", "owner", "revision", "config", "requires_password"],
        json!({
            "id":uuid_schema(),"owner":{"type":"string"},"revision":{"type":"integer","format":"int64"},
            "config":reference("PublicRouteConfig"),"requires_password":{"type":"boolean"}
        }),
    );
    schemas["PublicRouteSaved"] =
        json!({"allOf":[reference("PublicRoute"),reference("OperationId")]});
    schemas["PublicRouteState"] = object(
        &[
            "route",
            "listening",
            "security_group_id",
            "health",
            "members",
            "effective_relay_protocol",
            "effective_relay_compression",
            "relay_protocol_source",
            "metrics",
        ],
        json!({
            "route":reference("PublicRoute"),"listening":{"type":"boolean"},"security_group_id":nullable("string"),
            "health":reference("RouteHealth"),"members":array("RouteMember"),"effective_relay_protocol":nullable("string"),
            "effective_relay_compression":nullable("boolean"),"relay_protocol_source":{"type":"string"},
            "metrics":object(&["active","established","failed","upload","download"],json!({
                "active":{"type":"integer","minimum":0},"established":reference("Decimal"),
                "failed":reference("Decimal"),"upload":reference("Decimal"),"download":reference("Decimal")
            }))
        }),
    );
    schemas["PublicListeners"] = object(
        &["http", "https", "https_terminate"],
        json!({
            "http":nullable("string"),"https":nullable("string"),
            "https_terminate":nullable("string")
        }),
    );
    schemas["PublicRoutes"] = object(
        &["routes", "listener_mode", "endpoints", "bound_endpoints"],
        json!({
            "routes":array("PublicRouteState"),"listener_mode":{"enum":["on_demand","always_on"]},
            "endpoints":reference("PublicListeners"),"bound_endpoints":reference("PublicListeners")
        }),
    );
}
