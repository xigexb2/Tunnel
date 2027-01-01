//! 描述公网域名、路由和监听运行态的管理契约。

use super::{Access, array, error, nullable, object, parameter, path_uuid, reference, uuid_schema};
use serde_json::{Value, json};

mod downloads;
mod health;

fn issuance_domains() -> Value {
    json!({"type":"array","minItems":1,"maxItems":100,"uniqueItems":true,
        "description":"按填写顺序签发，第一项为主域名。通配域名须使用 DNS-01。",
        "items":{"type":"string","maxLength":253}})
}

pub(super) fn register(document: &mut Value) {
    downloads::register(document);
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
    let optional_certificate = json!({
        "type":["string","null"],
        "description":"选填。选择时必须为同一账号下的可用SSL证书，且实际证书须覆盖该域名。传 null 表示不关联或解除关联。"
    });
    paths["/public-domains"] = json!({
        "get":Access::Read.operation("listPublicDomains","读取授权的公网域名",&[],None,array("PublicDomain")),
        "post":Access::AdminWrite.operation("createPublicDomain","为指定账号注册公网域名",&[],Some(object(
            &["host"],json!({"host":{"type":"string"},"owner":{"type":["string","null"],"description":"省略时使用当前管理员账号"},"certificate_id":optional_certificate})
        )),reference("PublicDomain"))
    });
    paths["/public-domains/delete"] = json!({
        "post":Access::AdminWrite.operation("deletePublicDomains","批量删除公网域名",&[],Some(object(
            &["hosts"],json!({"hosts":{"type":"array","minItems":1,"maxItems":100,"items":{"type":"string"}}})
        )),object(&["deleted","blocked"],json!({"deleted":{"type":"integer"},"blocked":{"type":"array","items":{"type":"object"}}})))
    });
    paths["/public-domains/{host}"] = json!({
        "put":Access::AdminWrite.operation("updatePublicDomain","修改未关联证书或路由的公网域名",&host,Some(object(
            &["host"],json!({"host":{"type":"string"},"owner":{"type":["string","null"]},"certificate_id":optional_certificate})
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
    paths["/public-certificates"] = json!({
        "get":Access::Read.operation("listPublicCertificates","读取独立SSL证书",&[],None,object(&["items"],json!({"items":array("PublicCertificateResource")}))),
        "post":Access::AdminWrite.operation("createPublicCertificate","新建独立SSL证书",&[],Some(object(
            &["name","owner","source"],json!({"name":{"type":"string"},"owner":{"type":"string"},"source":{"enum":["manual","acme"],"description":"创建时选择，编辑时须提交原类型"},"enabled":{"type":"boolean","default":true}})
        )),reference("PublicCertificateResource"))
    });
    paths["/public-certificates/{id}"] = json!({
        "put":Access::AdminWrite.operation("updatePublicCertificate","更新独立SSL证书",&[parameter("id","path",true,json!({"type":"string"}))],Some(object(
            &["name","source","revision"],json!({"name":{"type":"string"},"source":{"enum":["manual","acme"],"description":"创建时选择，编辑时须提交原类型"},"enabled":{"type":"boolean","default":true},"revision":{"type":"integer","format":"int64"}})
        )),reference("PublicCertificateResource")),
        "delete":Access::AdminWrite.operation("deletePublicCertificate","删除未被引用的独立公网证书",&[parameter("id","path",true,json!({"type":"string"}))],None,object(
            &["deleted"],json!({"deleted":{"type":"boolean"}})
        ))
    });
    paths["/public-certificates/delete"] = json!({
        "post":Access::AdminWrite.operation("deletePublicCertificates","批量删除独立公网证书",&[],Some(object(
            &["ids"],json!({"ids":{"type":"array","uniqueItems":true,"minItems":1,"maxItems":100,"items":{"type":"string"}},"revisions":{"type":"object","additionalProperties":{"type":"integer","minimum":1}}})
        )),object(&["deleted","blocked"],json!({"deleted":{"type":"integer"},"blocked":{"type":"array","items":{"type":"object"}}})))
    });
    paths["/public-certificates/{id}/verify-domains"] = json!({
        "post":Access::SessionWrite.operation("verifyPublicCertificateDomains","核对当前叶证书覆盖的域名，不查询 DNS",&[parameter("id","path",true,json!({"type":"string"}))],
        Some(object(&["domains"],json!({"domains":{"type":"array","minItems":1,"maxItems":100,"items":{"type":"string","maxLength":253}}}))),
        object(&["fingerprint","items"],json!({"fingerprint":{"type":"string"},"items":{"type":"array","items":object(&["domain","matched","exact"],json!({"domain":{"type":"string"},"matched":{"type":"boolean"},"exact":{"type":"boolean","description":"证书 SAN 是否显式列出该域名"}}))}})))
    });
    paths["/public-certificates/{id}/issuance"] = json!({
        "get":Access::AdminRead.operation("readPublicCertificateIssuance","读取证书独立签发配置",&[parameter("id","path",true,json!({"type":"string"}))],None,object(&["config"],json!({"config":{"anyOf":[reference("PublicCertificateIssuance"),{"type":"null"}]}}))),
        "put":Access::AdminWrite.operation("savePublicCertificateIssuance","保存证书独立签发配置，不执行签发",&[parameter("id","path",true,json!({"type":"string"}))],Some(json!({
            "type":"object","additionalProperties":false,"required":["domains","provider","enabled","email","revision"],
            "properties":{"domains":issuance_domains(),"provider":{"enum":["dns01","http01"]},"enabled":{"type":"boolean"},
                "email":{"type":"string"},"revision":{"type":"integer","format":"int64"},
                "renew_before_days":{"type":"integer","minimum":2,"maximum":60,"default":10},
                "dns_provider":{"anyOf":[reference("AcmeDnsProvider"),{"type":"null"}]},
                "credential_id":{"anyOf":[reference("AcmeDnsCredentialId"),{"type":"null"}]}},
            "if":{"properties":{"provider":{"const":"dns01"}}},
            "then":{"required":["dns_provider","credential_id"],"properties":{"dns_provider":{"type":"string"},"credential_id":{"type":"string"}}},
            "else":{"properties":{"dns_provider":{"type":"null"},"credential_id":{"type":"null"}}}
        })),object(&["config"],json!({"config":reference("PublicCertificateIssuance")})))
    });
    paths["/public-certificates/{id}/issuance/run"] = json!({
        "post":Access::AdminWrite.operation("runPublicCertificateIssuance","按已保存的版本提交签发任务并启动续签",&[parameter("id","path",true,json!({"type":"string"}))],Some(object(
            &["revision"],json!({"revision":{"type":"integer","format":"int64","minimum":1}})
        )),object(&["config"],json!({"config":reference("PublicCertificateIssuance")})))
    });
    paths["/public-domains/{host}/certificate-binding"] = json!({
        "put":Access::AdminWrite.operation("bindPublicDomainCertificate","关联或解除域名证书",&host,Some(object(
            &[],json!({"certificate_id":optional_certificate,"expected_certificate_id":{"type":"string","description":"仅当原证书仍与域名关联时才允许换证或解绑"}})
        )),object(
            &["host","certificate_id"],json!({"host":{"type":"string"},"certificate_id":{"type":["string","null"]},"changed":{"type":"boolean"}})
        ))
    });
    paths["/public-routes"] = json!({
        "get":Access::Read.operation("listPublicRoutes","读取公网路由、监听和运行态",&[],None,reference("PublicRoutes")),
        "post":create_route
    });
    paths["/public-routes/ports"] = json!({
        "get":Access::Read.operation("listPublicWebPorts","读取当前账号可选的 Web、HTTPS 透传和 TCPMUX 共享端口",&[],None,array("PublicWebPort"))
    });
    paths["/public-routes/{id}"] = json!({"put":update_route,"delete":delete_route});

    let schemas = &mut document["components"]["schemas"];
    health::register(schemas);
    web_proxy_schemas(schemas);
    public_schemas(schemas);
}

/// Web 回源运行参数按字段覆盖，省略的字段使用网关默认行为。
fn web_proxy_schemas(schemas: &mut Value) {
    let timeout = json!({"type":["integer","null"],"minimum":100,"maximum":86_400_000});
    let names = json!({
        "type":"array","maxItems":24,"uniqueItems":true,
        "items":{"type":"string","minLength":1,"maxLength":64},
        "description":"HTTP 头名称，忽略大小写。不得重复或指定 Host、连接控制、来源及网关保留头。"
    });
    schemas["WebProxyRedirect"] = json!({
        "type":"object","additionalProperties":false,"required":["from","to"],
        "description":"按区分大小写的字面前缀替换响应 Location。两项均禁止换行和其他控制字符。",
        "properties":{
            "from":{"type":"string","minLength":1,"pattern":r"\S","examples":["https://internal.example.com/"]},
            "to":{"type":"string","examples":["https://app.example.com/"]}
        }
    });
    schemas["WebProxyOptions"] = json!({
        "type":"object","additionalProperties":false,
        "description":"仅适用于 Web 反向代理。连接、读取、发送超时单位为毫秒，省略时沿用网关默认值。",
        "properties":{
            "connect_timeout_ms":timeout,"read_timeout_ms":timeout,"send_timeout_ms":timeout,
            "client_max_body_size":{"type":["integer","null"],"minimum":0,"maximum":u64::MAX,
                "description":"请求体大小上限，单位为字节，0 表示不限。"},
            "hide_headers":names,"clear_request_headers":names,
            "host_mode":{"enum":["original","domain","proxy",null],
                "description":"original 保留来访 Host，domain 使用不含端口的来访域名，proxy 使用目标主机与非默认端口。显式 Host 改写优先。"},
            "ssl_name":{"type":["string","null"],"format":"hostname","maxLength":253,
                "description":"指定回源 TLS 的证书校验名与 SNI，必须为 DNS 名称。"},
            "redirect":{"anyOf":[reference("WebProxyRedirect"),{"type":"null"}]}
        }
    });
}

fn public_schemas(schemas: &mut Value) {
    let target = json!({
        "type":"string",
        "description":concat!(
            "Web 反向代理（kind=http）支持主机:端口或 http、https、ws、wss URL，最长 512 字节。",
            "主机可为 IPv4 或 ASCII 域名。直连时由服务器解析域名，其余由所选客户端解析。",
            "HTTP/WS 默认端口 80，HTTPS/WSS 默认端口 443。",
            "URL 中的规范路径前缀最长 128 字节，替换路由匹配前缀，省略路径时保留原路径。",
            "不接受用户信息、查询参数或片段。显式 Host 改写优先，其次遵循 web_proxy.host_mode。",
            "默认使用 URL 主机与非默认端口，裸地址保留来访 Host。TLS 默认校验目标主机，",
            "可用 web_proxy.ssl_name 指定校验名。WS/WSS URL 仅接受 WebSocket 升级请求。",
            "HTTPS 透传和 TCPMUX 使用 IP:端口，独立 WS/WSS 路径使用 targets 列表。"
        ),
        "examples":["127.0.0.1:8080", "https://app.example.com/api/", "wss://ws.example.com"]
    });
    schemas["PublicDomain"] = object(
        &[
            "host",
            "owner",
            "certificate_id",
            "certificate_name",
            "certificate",
        ],
        json!({
            "host":{"type":"string"},"owner":{"type":"string"},"certificate_id":{"type":["string","null"]},"certificate_name":{"type":["string","null"]},
            "certificate":{"anyOf":[reference("PublicDomainCertificate"),{"type":"null"}]}
        }),
    );
    schemas["PublicCertificateResource"] = object(
        &[
            "id",
            "owner",
            "name",
            "source",
            "enabled",
            "fingerprint",
            "expires_at",
            "uploaded_at",
            "algorithm",
            "status",
            "downloadable",
            "renewal_at",
            "domain_count",
            "domain_hosts",
            "revision",
        ],
        json!({
            "id":{"type":"string"},"owner":{"type":"string"},"name":{"type":"string"},
            "source":{"type":"string"},"enabled":{"type":"boolean"},"fingerprint":{"type":["string","null"]},
            "expires_at":{"type":["integer","null"],"format":"int64"},"uploaded_at":{"type":["integer","null"],"format":"int64"},
            "algorithm":{"type":["string","null"]},"downloadable":{"type":"boolean"},"renewal_at":nullable("integer"),
            "status":{"enum":["missing","configured","queued","running","valid","expiring","expired","failed"]},
            "domain_count":{"type":"integer","format":"int64"},"domain_hosts":{"type":"array","items":{"type":"string"}},"revision":{"type":"integer","format":"int64"}
        }),
    );
    schemas["PublicCertificateIssuance"] = object(
        &[
            "provider",
            "enabled",
            "email",
            "domains",
            "status",
            "credential_id",
            "credentials_configured",
            "renew_before_days",
            "renewal_at",
            "revision",
        ],
        json!({"renew_before_days":{"type":"integer","minimum":2,"maximum":60,"default":10},"renewal_at":nullable("integer"),"domains":issuance_domains(),"status":{"type":"string"},"last_error":nullable("string"),"last_attempt_at":nullable("integer"),"manual_retry_at":nullable("integer"),"next_attempt_at":nullable("integer"),"provider":{"enum":["dns01","http01"]},"enabled":{"type":"boolean"},"email":{"type":"string"},"dns_provider":{"type":["string","null"]},"credential_id":{"anyOf":[reference("AcmeDnsCredentialId"),{"type":"null"}]},"credentials_configured":{"type":"boolean"},"revision":{"type":"integer","format":"int64"}}),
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
            "provider":reference("MappingProvider"),"target":target
        }),
    );
    schemas["RouteMember"] = json!({"allOf":[reference("RouteBackend"),object(
        &["online","health"],json!({
            "online":{"type":"boolean","description":"客户端控制连接在线时为 true，服务器直连恒为 true。目标可用性由 health 独立表示。"},
            "health":{"anyOf":[reference("RouteHealth"),{"type":"null"}]}
        })
    )]});
    schemas["PublicRouteConfig"] = object(
        &["label", "host", "kind", "provider", "target", "enabled"],
        json!({
            "label":{"type":"string"},"host":{"type":"string"},"kind":{"enum":["http","https","tcpmux","ws","wss"]},
            "provider":reference("MappingProvider"),"target":target,"enabled":{"type":"boolean"},
            "waf_enabled":{"anyOf":[{"type":"boolean"},{"type":"null"}],"description":"仅服务端终止的 HTTP 入口使用，包括启用 TLS 的 HTTPS 终止。显式值覆盖客户端 WAF 开关，省略时继承所属客户端开关。新规则库未配置客户端时默认为关闭，只有从 0.0.6 旧策略迁移并启用兼容回退时才继承旧全局开关。HTTPS 透传、TCPMUX、WS/WSS 等不经过 Tunnel 内部 HTTP WAF。"},
            "ingress_id":uuid_schema(),
            "port":{"type":"integer","minimum":1,"maximum":65535,"description":"WS/WSS 路径使用所属入口的业务端口。"},
            "listen_port":{"type":"integer","minimum":1,"maximum":65535,"description":"Web 反向代理、HTTPS 透传和 TCPMUX 必须从端口池选择监听端口。可复用同一个 TCP 端口。"},
            "ingress_endpoints":{"type":"array","maxItems":64,"items":{"type":"string","maxLength":36},"description":"公网入口 Endpoint 节点编号列表，留空由服务端承载入口。"},
            "web_tls":{"type":"boolean","default":false,"description":"启用 HTTPS/WSS，需要有效业务证书"},
            "web_http3":{"type":"boolean","default":false,"description":"HTTPS 路由同时使用同号 UDP 监听 HTTP/3"},
            "web_proxy":{"anyOf":[reference("WebProxyOptions"),{"type":"null"}]},
            "targets":{"type":"array","minItems":1,"maxItems":8,"items":reference("RouteSocketTarget")},
            "path":{"type":"string","default":"/"},"username":nullable("string"),"route_user":nullable("string"),
            "request_header_rules":{"type":"array","items":reference("HttpHeaderRule"),"maxItems":24},
            "response_header_rules":{"type":"array","items":reference("HttpHeaderRule"),"maxItems":24},
            "force_https":{"type":"boolean","default":false},"connect_passthrough":{"type":"boolean","default":false},
            "proxy_protocol":{"enum":["v1","v2",null]},"relay_protocol":{"enum":["tcp","kcp","quic","websocket","wss","mqtt",null]},
            "relay_compression":nullable("boolean"),"health_check":{"anyOf":[reference("RouteHealthCheck"),{"type":"null"}],
                "description":"公网路由为完整替换，省略或传 null 移除检查。独立 WS/WSS 路径通过路径接口更新。"},
            "backends":{"type":"array","items":reference("RouteBackend"),"maxItems":7,
                "description":"附加目标与主目标采用相同的地址规则，WS/WSS 专用目标不能与 HTTP/HTTPS 或裸地址混用。"}
        }),
    );
    let direct = json!({"properties":{"provider":{"const":tunnel_storage::SERVER_PROVIDER}}});
    schemas["PublicRouteConfig"]["allOf"] = json!([reference("RouteTargetHealthPolicy"),{
        "if":{"properties":{"web_proxy":{"type":"object"}},"required":["web_proxy"]},
        "then":{"properties":{"kind":{"const":"http"}}}
    },{
        "if":direct,
        "then":{"properties":{
            "relay_protocol":{"type":"null"},"relay_compression":{"type":"null"},
            "backends":{"items":direct},"targets":{"items":direct}
        }},
        "else":{"properties":{
            "backends":{"items":{"not":direct}},"targets":{"items":{"not":direct}}
        }}
    }]);
    schemas["PublicRouteConfig"]["if"] = json!({
        "properties":{"kind":{"enum":["http","https","tcpmux"]}},
        "required":["kind"]
    });
    schemas["PublicRouteConfig"]["then"] = json!({"required":["listen_port"],"not":{"required":["port"]},
               "properties":{"health_check":{"properties":{"kind":{"not":{"const":"udp"}}}}}});
    schemas["PublicRouteConfig"]["else"] =
        json!({"required":["port","targets","ingress_id"],"not":{"required":["listen_port"]}});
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
    schemas["PublicRoutes"] = object(
        &["routes", "listener_mode"],
        json!({
            "routes":array("PublicRouteState"),"listener_mode":{"const":"on_demand"}
        }),
    );
}
