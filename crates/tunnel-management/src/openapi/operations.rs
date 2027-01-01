//! 访问者、链路诊断、设备扩展与其他运维管理契约。

mod history;
mod profile;
mod target_presets;

use super::{Access, array, error, nullable, object, parameter, reference, uuid_schema};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let path = parameter(
        "path",
        "query",
        true,
        json!({"type":"string","description":"以斜杠开头的映射路径"}),
    );
    let updated = object(&["updated"], json!({"updated":{"type":"boolean"}}));
    let paths = &mut document["paths"];
    paths["/visitor-mappings"] = json!({
        "post":Access::Write.operation("createVisitorMapping","为来源客户端配置监听，并创建到目标客户端的映射",&[],Some(reference("VisitorMappingInput")),reference("Mapping"))
    });
    let grant_path = parameter(
        "path",
        "path",
        true,
        json!({"type":"string","description":"将含首个斜杠的完整映射路径编码为一个 URL 路径段"}),
    );
    paths["/mapping-visitors/{path}"] = json!({
        "get":Access::Read.operation("listMappingVisitors","读取指定映射的访问者授权和监听",std::slice::from_ref(&grant_path),None,array("VisitorAccess"))
    });
    let grant_target = [grant_path, parameter("device", "path", true, uuid_schema())];
    paths["/mapping-visitors/{path}/{device}"] = json!({
        "put":Access::Write.operation("saveMappingVisitor","保存映射中的访问者授权、监听及 XTCP 策略",&grant_target,Some(reference("VisitorInput")),json!({
            "allOf":[reference("VisitorChange"),object(&["enabled"],json!({"enabled":{"type":"boolean"}}))]
        })),
        "delete":Access::Write.operation("removeMappingVisitor","撤销指定设备授权并断开存量连接",&grant_target,None,json!({
            "allOf":[reference("VisitorChange"),object(&["deleted"],json!({"deleted":{"type":"boolean"}}))]
        }))
    });
    paths["/private-access/rotate"] = json!({
        "post":Access::Write.operation("rotatePrivateAccessKey","更换私有映射访问密钥",&[],Some(object(
            &["path"],json!({"path":{"type":"string"}})
        )),object(&["access_key"],json!({"access_key":{"type":"string","readOnly":true}})))
    });
    paths["/private-access/grants"] = json!({
        "get":Access::Read.operation("listPrivateAccessGrants","查看指定私有映射的临时访问授权",std::slice::from_ref(&path),None,array("PrivateAccessGrant")),
        "put":Access::Write.operation("savePrivateAccessGrant","保存私有访问授权的生效和截止时间",&[],Some(object(
            &["target","starts_at","expires_at"],json!({"target":reference("VisitorTarget"),
                "starts_at":{"type":"integer","format":"int64","description":"Unix 秒"},
                "expires_at":{"type":"integer","format":"int64","description":"Unix 秒"}})
        )),updated.clone())
    });
    paths["/private-access/grants/revoke"] = json!({
        "post":Access::Write.operation("revokePrivateAccessGrant","撤销临时授权并断开存量访问",&[],Some(reference("VisitorTarget")),updated)
    });
    paths["/proxy-diagnostics"] = json!({
        "get":Access::Read.operation("listProxyDiagnostics","读取业务映射及入口端点运行态",&[],None,reference("ProxyDiagnosticsSnapshot"))
    });
    let mut probe = Access::Write.operation(
        "probeProxyLink",
        "主动探测网关到已授权映射的连接",
        std::slice::from_ref(&path),
        None,
        reference("ProxyLinkDiagnostics"),
    );
    probe["responses"]["429"] = error("主动探测额度已满");
    paths["/proxy-diagnostics/link"] = json!({
        "get":Access::Read.operation("inspectProxyLink","读取指定映射的分段诊断",&[path],None,reference("ProxyLinkDiagnostics")),
        "post":probe
    });
    catalog_and_ssh(paths);
    profile::register(document);
    history::register(document);
    target_presets::register(document);
    schemas(&mut document["components"]["schemas"]);
}

fn catalog_and_ssh(paths: &mut Value) {
    paths["/protocol-catalog"] = json!({
        "get":Access::Read.operation("listProtocolCatalog","读取已实现的业务协议和入口状态",&[],None,array("ProtocolCatalogEntry"))
    });
    let protocol = [parameter(
        "id",
        "path",
        true,
        json!({"type":"string","enum":["tcp","udp","http","https","tcpmux","stcp","sudp","xtcp"]}),
    )];
    paths["/protocol-catalog/{id}/label"] = json!({
        "put":Access::AdminWrite.operation("setProtocolLabel","设置协议的展示名称",&protocol,Some(reference("ProtocolLabel")),reference("ProtocolLabel")),
        "delete":Access::AdminWrite.operation("resetProtocolLabel","恢复协议的内置展示名称",&protocol,None,object(
            &["label_override"],json!({"label_override":{"type":"null"}})
        ))
    });
    let owner = parameter(
        "owner",
        "path",
        true,
        json!({"type":"string","pattern":"^[a-zA-Z0-9_.-]{1,40}$"}),
    );
    paths["/ssh-gateway-identities"] = json!({
        "get":Access::AdminRead.operation("listSshGatewayIdentities","读取 SSH 反向监听授权",&[],None,array("SshGatewayIdentity"))
    });
    paths["/ssh-gateway-identities/{owner}"] = json!({
        "put":Access::AdminWrite.operation("setSshGatewayIdentity","按版本保存 SSH 公钥和监听端口",std::slice::from_ref(&owner),Some(object(
            &["public_key","ports"],json!({"public_key":{"type":"string","maxLength":1024,"description":"OpenSSH Ed25519 公钥"},
                "ports":reference("SshGatewayPorts"),"expected_revision":{"anyOf":[uuid_schema(),{"type":"null"}]}})
        )),reference("SshGatewayIdentity")),
        "delete":Access::AdminWrite.operation("revokeSshGatewayIdentity","按版本撤销 SSH 反向监听授权",&[
            owner,parameter("expected_revision","query",true,uuid_schema())
        ],None,object(&["revoked"],json!({"revoked":{"type":"boolean"}})))
    });
}

fn schemas(schemas: &mut Value) {
    schemas["VisitorMappingInput"] = object(
        &["mapping", "device", "listen"],
        json!({
            "mapping":reference("MappingInput"),"device":uuid_schema(),
            "listen":{"type":"string","description":"来源客户端的 IP 地址和监听端口"},
            "gateway_endpoint":{"type":"string","description":"留空使用服务端公布的业务入口"}
        }),
    );
    schemas["VisitorTarget"] = object(
        &["path", "device"],
        json!({
            "path":{"type":"string"},"device":uuid_schema()
        }),
    );
    schemas["XtcpRetryPolicy"] = object(
        &[
            "direct_timeout_ms",
            "min_retry_interval_seconds",
            "max_retries_per_hour",
        ],
        json!({
            "direct_timeout_ms":{"type":"integer","minimum":100,"maximum":3000},
            "min_retry_interval_seconds":{"type":"integer","minimum":1,"maximum":3600},
            "max_retries_per_hour":{"type":"integer","minimum":1,"maximum":60}
        }),
    );
    schemas["VisitorInput"] = object(
        &["enabled"],
        json!({
            "enabled":{"type":"boolean"},"listen":{"type":["string","null"],"description":"来源客户端的 IP 地址和非零端口"},
            "gateway_endpoint":{"type":["string","null"],"description":"网关业务入口支持 WSS、TCP/TLS 和 QUIC，与 listen 同时填写或同时留空"},
            "xtcp_retry":{"anyOf":[reference("XtcpRetryPolicy"),{"type":"null"}]},
            "xtcp_fallback":{"type":["string","null"],"description":"该设备已有托管访问授权的 STCP 备用路径"}
        }),
    );
    schemas["VisitorAccess"] = json!({"allOf":[reference("VisitorTarget"),reference("VisitorInput"),object(
        &["label","kind","mapping_enabled","listen","gateway_endpoint","xtcp_retry","xtcp_fallback"],json!({
            "label":{"type":"string"},"kind":{"type":"string"},"mapping_enabled":{"type":"boolean"}
        })
    )]});
    schemas["VisitorChange"] = object(
        &["operation_id", "revision"],
        json!({
            "operation_id":uuid_schema(),"revision":reference("Decimal")
        }),
    );
    schemas["PrivateAccessGrant"] = object(
        &["device", "starts_at", "expires_at", "status"],
        json!({
            "device":uuid_schema(),"starts_at":{"type":"integer","format":"int64"},
            "expires_at":{"type":"integer","format":"int64"},"status":{"enum":["revoked","expired","scheduled","active"]}
        }),
    );
    schemas["ProtocolLabel"] = object(
        &["label", "enabled"],
        json!({
            "label":{"type":"string","minLength":1,"maxLength":60},"enabled":{"type":"boolean"}
        }),
    );
    schemas["ProtocolCatalogEntry"] = object(
        &[
            "id",
            "name",
            "description",
            "ingresses",
            "display_name",
            "label_override",
        ],
        json!({
            "id":{"type":"string"},"name":{"type":"string"},"description":{"type":"string"},"display_name":{"type":"string"},
            "ingresses":{"type":"array","items":object(&["name","enabled"],json!({"name":{"type":"string"},"enabled":{"type":"boolean"}}))},
            "label_override":{"anyOf":[reference("ProtocolLabel"),{"type":"null"}]}
        }),
    );
    schemas["SshGatewayPorts"] = json!({"type":"array","minItems":1,"maxItems":16,"uniqueItems":true,"items":{"type":"integer","minimum":1,"maximum":65535}});
    schemas["SshGatewayIdentity"] = object(
        &["owner", "public_key", "revision", "ports"],
        json!({
            "owner":{"type":"string"},"public_key":{"type":"string"},"revision":uuid_schema(),"ports":reference("SshGatewayPorts")
        }),
    );
    diagnostics_schemas(schemas);
}

fn diagnostics_schemas(schemas: &mut Value) {
    schemas["P2pDiagnostics"] = object(
        &[
            "enabled",
            "provider_ready",
            "active",
            "established",
            "failed",
            "fallback",
        ],
        json!({
            "enabled":{"type":"boolean"},"provider_ready":{"type":"boolean"},"active":{"type":"integer","minimum":0},
            "established":reference("Decimal"),"failed":reference("Decimal"),"fallback":reference("Decimal"),
            "client_cooldown_relay":reference("Decimal"),"client_retry_budget_relay":reference("Decimal"),
            "direct_to_relay":reference("Decimal"),"relay_to_direct":reference("Decimal"),
            "last_path":nullable("string"),"last_failure":nullable("string"),"last_failure_detail":nullable("string"),
            "last_failure_ms":nullable("integer"),"last_failure_probe":{"anyOf":[object(&["visitor","provider"],json!({
                "visitor":{"type":"string"},"provider":{"type":"string"}
            })),{"type":"null"}]}
        }),
    );
    schemas["ProxyDiagnosticsMapping"] = object(
        &[
            "path",
            "label",
            "protocol",
            "port",
            "provider",
            "target",
            "visitor_count",
            "state",
            "detail",
            "active",
            "established",
            "failed",
            "p2p",
            "bandwidth",
        ],
        json!({
            "path":{"type":"string"},"label":{"type":"string"},"protocol":{"type":"string"},
            "port":nullable("integer"),"provider":reference("MappingProvider"),"target":{"type":"string"},
            "visitor_count":nullable("integer"),"state":{"type":"string"},"detail":{"type":"string"},
            "active":{"type":"integer","minimum":0},"established":reference("Decimal"),"failed":reference("Decimal"),
            "p2p":{"anyOf":[reference("P2pDiagnostics"),{"type":"null"}]},
            "bandwidth":object(&["supported","limits"],json!({"supported":{"type":"boolean"},"limits":reference("MappingBandwidth")}))
        }),
    );
    // 保留旧的单条映射 schema 名称，兼容已生成的管理端类型。
    schemas["ProxyDiagnostics"] = reference("ProxyDiagnosticsMapping");
    schemas["ProxyDiagnosticsEndpoint"] = object(
        &[
            "id",
            "name",
            "address",
            "enabled",
            "status",
            "active_listeners",
            "active_connections",
            "bytes_up",
            "bytes_down",
            "capabilities",
            "routes",
            "reason",
            "traffic_reported",
        ],
        json!({
            "id":{"type":"string"},"name":{"type":"string"},"address":{"type":"string"},
            "enabled":{"type":"boolean"},"status":{"type":"string"},
            "active_listeners":{"type":"integer","minimum":0},"active_connections":{"type":"integer","minimum":0},
            "bytes_up":nullable("string"),"bytes_down":nullable("string"),
            "capabilities":{"type":"array","items":{"type":"string"}},"reason":{"type":"string"},
            "routes":{"type":"array","items":object(&["id","label","host","kind","enabled"],json!({
                "id":{"type":"string"},"label":{"type":"string"},"host":{"type":"string"},
                "kind":{"type":"string"},"enabled":{"type":"boolean"}
            }))},
            "traffic_reported":{"type":"boolean"}
        }),
    );
    schemas["ProxyDiagnosticsSnapshot"] = object(
        &["mappings", "endpoints"],
        json!({"mappings":array("ProxyDiagnosticsMapping"),"endpoints":array("ProxyDiagnosticsEndpoint")}),
    );
    schemas["ProxyLinkDiagnostics"] = object(
        &[
            "version",
            "protocol",
            "checked_at",
            "completed_at",
            "gateway_expires_at",
            "provider_expires_at",
            "relay_protocol",
            "probe_elapsed_ms",
            "stages",
        ],
        json!({
            "version":{"const":1},"protocol":{"type":"string"},"checked_at":{"type":"integer","format":"int64"},
            "completed_at":{"type":"integer","format":"int64"},"gateway_expires_at":nullable("integer"),
            "provider_expires_at":nullable("integer"),"relay_protocol":nullable("string"),
            "probe_elapsed_ms":{"type":["integer","null"],"minimum":0},
            "stages":{"type":"array","items":object(&["stage","status","source"],json!({
                "stage":{"type":"string"},"status":{"type":"string"},"source":{"type":"string"}
            }))}
        }),
    );
}
