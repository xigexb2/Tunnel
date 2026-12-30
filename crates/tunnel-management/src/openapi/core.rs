//! 管理首页、设备与映射使用的共享结构。

use super::{array, nullable, object, reference, uuid_schema};
use serde_json::{Value, json};

pub(super) fn schemas() -> Value {
    let mut schemas = json!({
        "Decimal":{"type":"string","pattern":"^[0-9]+$","description":"十进制字符串，保留整数精度"},
        "Error":object(&["error"], json!({
            "error":{"type":"string"},"code":{"type":"string","pattern":"^[a-z][a-z0-9_]*$"},
            "trace_id":uuid_schema(),"field_errors":{"type":"object","additionalProperties":{"type":"string"},
                "description":"通用错误当前携带空字典，调用方可忽略未提供此字段的自定义错误"}
        })),
        "OperationId":object(&["operation_id"], json!({"operation_id":uuid_schema()})),
        "Ok":object(&["ok"], json!({"ok":{"type":"boolean"}})),
        "AccountRole":{"type":"string","enum":["admin","user",""]},
        "Account":object(&["username","role","must_change","enabled","revision"], json!({
            "username":{"type":"string"},"role":reference("AccountRole"),"must_change":{"type":"boolean"},
            "enabled":{"type":"boolean"},"revision":reference("Decimal")
        })),
        "RelayProtocol":{"type":"string","enum":["tcp","kcp","quic","websocket","wss","mqtt"]},
        "ConsoleSnapshot":object(&["status","clients","mappings"], json!({
            "status":reference("Status"),"clients":array("Client"),"mappings":array("Mapping")
        })),
        "Snapshot":reference("ConsoleSnapshot")
    });
    client_schemas(&mut schemas);
    mapping_schemas(&mut schemas);
    status_schemas(&mut schemas);
    super::ddns::schemas(&mut schemas);
    super::firewall::schemas(&mut schemas);
    super::webterminal::schemas(&mut schemas);
    super::waf::schemas(&mut schemas);
    super::availability::schemas(&mut schemas);
    schemas
}

fn client_schemas(schemas: &mut Value) {
    schemas["ClientType"] = json!({"type":"string","enum":["native","frp","neutrino"]});
    schemas["ClientPage"] = object(
        &["items", "total", "page", "page_size"],
        json!({
            "items":array("Client"), "total":{"type":"integer","minimum":0},
            "page":{"type":"integer","minimum":1},
            "page_size":{"type":"integer","minimum":1,"maximum":100}
        }),
    );
    schemas["ClientCapabilities"] = object(
        &["udp_session", "proxy_protocol", "p2p", "config_snapshot"],
        json!({
            "udp_session":{"type":"boolean"},"proxy_protocol":{"type":"boolean"},
            "p2p":{"type":"boolean"},"config_snapshot":{"type":"boolean"}
        }),
    );
    schemas["ClientProfile"] = object(
        &["feature_gates", "metadata", "annotations"],
        json!({
            "feature_gates":{"type":"object","additionalProperties":{"type":"boolean"}},
            "metadata":{"type":"object","additionalProperties":{"type":"string"}},
            "annotations":{"type":"object","additionalProperties":{"type":"string"}}
        }),
    );
    schemas["DeviceResources"] = device_resources();
    schemas["Client"] = object(
        &[
            "id",
            "label",
            "note",
            "apply_global_security_group",
            "client_type",
            "protocol_enabled",
            "has_legacy_neutrino",
            "access",
            "rotate",
            "online",
            "certificate",
            "peer_generation",
            "last_peer_generation",
            "last_connected_at",
            "control_heartbeat_secs",
            "profile",
            "capabilities",
            "relay_protocols",
            "default_relay_protocol",
            "default_relay_compression",
        ],
        json!({
            "id":uuid_schema(),"label":{"type":"string"},"note":{"type":"string","maxLength":360},
            "apply_global_security_group":{"type":"boolean","description":"是否应用全局安全组，默认开启"},
            "client_type":reference("ClientType"), "protocol_enabled":{"type":"boolean"},
            "has_legacy_neutrino":{"type":"boolean"},
            "access":reference("ClientAccess"),
                "rotate":{"type":"boolean"},"online":{"type":"boolean"},"certificate":nullable("string"),
                "control_heartbeat_secs":nullable("integer"),
            "peer_generation":nullable("integer"),"profile":nullable_ref("ClientProfile"),
            "resources":nullable_ref("DeviceResources"),
            "last_peer_generation":nullable("integer"),
            "last_connected_at":{"type":["integer","null"],"format":"int64","description":"最近成功控制握手的 Unix 毫秒时间戳"},
            "capabilities":nullable_ref("ClientCapabilities"),"relay_protocols":array("RelayProtocol"),
            "default_relay_protocol":nullable_ref("RelayProtocol"),"default_relay_compression":nullable("boolean")
        }),
    );
}

/// 客户端列表和管理实时快照共享同一资源对象。未采集到的指标保留 null。
fn device_resources() -> Value {
    let scope = json!({"type":"string","enum":["host","cgroup","unknown"]});
    let mut sample = object(
        &[
            "received_at_ms",
            "deployment",
            "cpu_scope",
            "memory_scope",
            "cpu_percent",
            "cpu_cores",
            "memory_used_bytes",
            "memory_total_bytes",
            "disk_used_bytes",
            "disk_total_bytes",
        ],
        json!({
            "received_at_ms":{"type":"integer","format":"int64","description":"服务端收到该报告时的 Unix 毫秒时间戳"},
            "deployment":{"type":"string","enum":["native","container","unknown"]},
            "cpu_scope":scope, "memory_scope":scope,
            "cpu_percent":{"type":["number","null"],"minimum":0,"maximum":100},
            "cpu_cores":{"type":["number","null"],"exclusiveMinimum":0,"maximum":65536},
            "memory_used_bytes":{"type":["integer","null"],"minimum":0},
            "memory_total_bytes":{"type":["integer","null"],"minimum":1},
            "disk_used_bytes":{"type":["integer","null"],"minimum":0},
            "disk_total_bytes":{"type":["integer","null"],"minimum":1}
        }),
    );
    sample["description"] = json!(concat!(
        "仅返回当前账号客户端最新的资源样本，每 15 秒上报一次。离线、尚无样本或超过 45 秒时 resources 为空或省略。",
        "容器的 CPU、内存按各自 scope 区分 cgroup 配额与可见主机，unknown 表示无法识别。",
        "容量以字节计，同一资源的已用量和总量成对返回或同时为空。磁盘统计客户端工作目录所在文件系统。"
    ));
    sample
}

/// 按 TCP、UDP 的顺序合并业务协议，跨传输协议的选项只列一次。
fn business_protocols() -> Value {
    let tcp = tunnel_storage::Mapping::TCP_BUSINESS_PROTOCOLS;
    let udp = tunnel_storage::Mapping::UDP_BUSINESS_PROTOCOLS;
    let mut names = tcp.to_vec();
    names.extend(udp.iter().filter(|name| !tcp.contains(name)).copied());
    json!({
        "type":"array","uniqueItems":true,"maxItems":tcp.len().max(udp.len()),"default":[],
        "items":{"type":"string","enum":names},
        "description":"原生同协议入口可选多个业务协议，匹配任一即放行。留空跳过协议识别，UDP 响应预算模式不可选。"
    })
}

fn mapping_schemas(schemas: &mut Value) {
    schemas["HttpHeaderRule"] = object(
        &["name", "source"],
        json!({
            "name":{"type":"string","maxLength":64},
            "source":{"enum":["fixed","request_header","source_ip","source_port"]},
            "value":{"type":"string","maxLength":1024,"description":"读取配置时，固定值仅对具备对应配置编辑权限的账号可见"}
        }),
    );
    schemas["TargetProtocol"] =
        json!({"type":"string","enum":["tcp","udp","http","https","ws","wss"]});
    schemas["TargetEncoding"] =
        json!({"type":"string","enum":["raw","query","json","form","multipart"]});
    schemas["TargetAdapter"] = object(
        &["path", "method", "encoding"],
        json!({
            "path":{"type":"string","maxLength":1024},
            "method":{"type":"string","enum":["GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS"]},
            "encoding":reference("TargetEncoding"),"key":{"type":"string","maxLength":64},
            "request_headers":{"type":"array","items":reference("HttpHeaderRule"),"maxItems":24}
        }),
    );
    // 部分校验器只把 format 当成注解，需显式区分客户端 UUID 与保留标识。
    let mut client = uuid_schema();
    client["pattern"] = json!("^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$");
    schemas["MappingProvider"] = json!({
        "type":"string",
        "anyOf":[client, {"const":tunnel_storage::SERVER_PROVIDER}],
        "description":concat!(
            "填写本账号的原生客户端 UUID，或填写 server 由服务器直接连接目标。",
            "直连不需要客户端记录和配置回执，仍受账号、端口授权与安全组约束。",
            "同一路由的所有目标必须采用相同的连接方式，直连不使用中继协议和压缩。"
        )
    });
    schemas["MappingInput"] = object(
        &["path", "label", "kind", "provider", "target", "enabled"],
        json!({
            "path":{"type":"string"},"label":{"type":"string"},"kind":{"type":"string","enum":["tcp","udp","stcp","sudp","xtcp"]},
            "provider":reference("MappingProvider"),"target":{"type":"string"},"enabled":{"type":"boolean"},"note":{"type":"string","maxLength":360},
            "apply_global_security_group":{"type":"boolean","description":"是否应用全局安全组，默认开启"},
            "apply_client_security_group":{"type":"boolean","description":"是否应用所属客户端安全组，默认开启"},"port":port(),
            "business_protocols":business_protocols(),
            "first_data_timeout_secs":{"type":"integer","minimum":1,"maximum":120,"default":tunnel_storage::DEFAULT_FIRST_DATA_TIMEOUT_SECS,
                "description":"原生 TCP 从接入到收到访问方首字节或完成协议识别的总时限，单位为秒。目标先发时仍生效。"},
            "server_speaks_first":{"type":"boolean","default":false,
                "description":"同协议原生 TCP 允许先连接目标接收问候语，访问方仍须按时发送首字节。与业务协议白名单互斥。"},
            "udp_policy":object(&["responses","timeout_ms"], json!({
                "responses":{"type":"integer","minimum":0,"maximum":1024},
                "timeout_ms":{"type":"integer","minimum":0,"maximum":60000}
            })),
            "proxy_protocol":{"enum":["v1","v2",null]},"relay_protocol":nullable_ref("RelayProtocol"),
            "target_protocol":reference("TargetProtocol"),
            "target_idle_ms":{"type":"integer","minimum":1000,"maximum":300000,"default":30000},
            "target_adapter":reference("TargetAdapter"),
            "relay_compression":nullable("boolean")
        }),
    );
    schemas["MappingInput"]["if"] =
        json!({"properties":{"provider":{"const":tunnel_storage::SERVER_PROVIDER}}});
    schemas["MappingInput"]["then"] = json!({
        "description":"服务器直连只支持有监听端口的 TCP 或 UDP 映射，目标协议须与入口相同。",
        "required":["port"],
        "properties":{"relay_protocol":{"type":"null"},"relay_compression":{"type":"null"}},
        "not":{"required":["target_adapter"]},
        "oneOf":[
            {"properties":{"kind":{"const":"tcp"},"target_protocol":{"const":"tcp"}}},
            {"properties":{"kind":{"const":"udp"},"target_protocol":{"const":"udp"}}}
        ]
    });
    schemas["MappingConfigVersion"] = object(
        &[
            "desired_revision",
            "applied_revision",
            "operation_id",
            "config_state",
            "config_error",
        ],
        json!({
            "desired_revision":reference("Decimal"),"applied_revision":reference("Decimal"),
            "operation_id":nullable("string"),"config_state":{"type":"string","enum":["pending","committed","applied","failed"]},
            "config_error":nullable("string"),"desired_mapping":nullable_ref("MappingInput")
        }),
    );
    schemas["MappingChange"] = reference("MappingConfigVersion");
    schemas["MappingRelay"] = object(
        &[],
        json!({
            "relay_protocol":nullable_ref("RelayProtocol"),"effective_relay_protocol":nullable_ref("RelayProtocol"),
            "relay_protocol_source":{"type":"string","enum":["mapping","provider"]},
            "target_protocol":reference("TargetProtocol"),
            "target_idle_ms":{"type":"integer","minimum":1000,"maximum":300000,"default":30000},
            "target_adapter":reference("TargetAdapter"),
            "relay_compression":nullable("boolean"),"effective_relay_compression":nullable("boolean")
        }),
    );
    schemas["Mapping"] = json!({"allOf":[
        reference("MappingInput"),reference("MappingConfigVersion"),reference("MappingRelay"),
        object(&["effective_relay_protocol","relay_protocol_source","effective_relay_compression",
            "note","apply_global_security_group","apply_client_security_group"], json!({
            "note":{"type":"string"},"apply_global_security_group":{"type":"boolean"},"apply_client_security_group":{"type":"boolean"},
            "effective_relay_protocol":nullable_ref("RelayProtocol"),
            "relay_protocol_source":{"type":"string","enum":["mapping","provider"]},
            "effective_relay_compression":nullable("boolean"),"listening":{"type":"boolean"},
            "drain_until":{"type":["integer","null"],"format":"int64","description":"排空截止 Unix 秒"}
        }))
    ]});
    schemas["MappingToggleInput"] = object(
        &["enabled"],
        json!({
            "enabled":{"type":"boolean"},"disable_mode":{"type":"string","enum":["force","drain"],"default":"force"},
            "expected_revision":reference("Decimal"),
            "drain_seconds":{"type":"integer","minimum":1,"maximum":300,"default":30,"description":"仅 TCP 或 STCP 的排空停用使用"}
        }),
    );
    schemas["MappingToggleResult"] = object(
        &["enabled", "operation_id"],
        json!({
            "enabled":{"type":"boolean"},"operation_id":nullable("string"),"listening":{"type":"boolean"},
            "desired_revision":reference("Decimal"),"applied_revision":reference("Decimal"),
            "config_state":{"type":"string","enum":["pending","committed","applied","failed"]},"config_error":nullable("string"),
            "desired_mapping":nullable_ref("MappingInput"),"disable_mode":{"type":"string","enum":["force","drain"]},
            "drain_until":{"type":"integer","format":"int64","description":"排空截止 Unix 秒"}
        }),
    );
}

fn status_schemas(schemas: &mut Value) {
    schemas["WorkLatency"] = object(
        &["milliseconds", "age_ms"],
        json!({
            "milliseconds":{"type":"number","minimum":0},"age_ms":{"type":"integer","minimum":0}
        }),
    );
    schemas["NativeIngressStatus"] = object(
        &["address", "ports", "max_ports_per_provider"],
        json!({
            "address":{"type":"string"},"ports":{"type":"array","items":{"type":"array","prefixItems":[port(),port()],"minItems":2,"items":false}},
            "max_ports_per_provider":{"type":"integer","minimum":0}
        }),
    );
    schemas["RouteMetrics"] = object(
        &[
            "active",
            "established",
            "failed",
            "upload",
            "download",
            "datagrams_up",
            "datagrams_down",
        ],
        json!({
            "active":{"type":"integer","minimum":0},"established":reference("Decimal"),"failed":reference("Decimal"),
            "upload":reference("Decimal"),"download":reference("Decimal"),"datagrams_up":reference("Decimal"),"datagrams_down":reference("Decimal")
        }),
    );
    schemas["Status"] = object(
        &[
            "online",
            "work_latency",
            "native",
            "route_metrics",
            "upload",
            "download",
            "udp_active",
            "datagrams_up",
            "datagrams_down",
        ],
        json!({
            "online":{"type":"integer","minimum":0},"work_latency":nullable_ref("WorkLatency"),"native":nullable_ref("NativeIngressStatus"),
            "route_metrics":{"type":"object","additionalProperties":reference("RouteMetrics")},
            "upload":reference("Decimal"),"download":reference("Decimal"),"udp_active":{"type":"integer","minimum":0},
            "datagrams_up":reference("Decimal"),"datagrams_down":reference("Decimal")
        }),
    );
}

fn nullable_ref(name: &str) -> Value {
    json!({"anyOf":[reference(name),{"type":"null"}]})
}

fn port() -> Value {
    json!({"type":"integer","minimum":1,"maximum":65535})
}
