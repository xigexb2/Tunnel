//! 描述管理台与自动化客户端使用的操作契约。

mod access;
mod history;
mod notifications;
mod rotation;
mod security;

use axum::Json;
use serde_json::{Value, json};

pub(super) async fn document() -> Json<Value> {
    let project = parameter(
        "X-Xigexb-Project",
        "header",
        false,
        json!({"type":"string","format":"uuid"}),
    );
    let write = parameter(
        "X-Xigexb-Request",
        "header",
        true,
        json!({"type":"string","enum":["1"]}),
    );
    let cursor = parameter("Last-Event-ID", "header", false, json!({"type":"string"}));
    let mapping_path = parameter(
        "path",
        "path",
        true,
        json!({"type":"string","description":"映射标识，去除首个斜杠后对整个路径参数进行编码"}),
    );
    let operation_id = parameter("id", "path", true, json!({"type":"string","format":"uuid"}));
    let device = parameter(
        "device",
        "path",
        true,
        json!({"type":"string","format":"uuid"}),
    );
    let mut login = operation(
        "login",
        "创建管理会话",
        &[&write],
        Some(json!({
            "type":"object", "required":["username","password"],
            "properties":{"username":{"type":"string"},"password":{"type":"string","format":"password"}}
        })),
        reference("Account"),
    );
    login["security"] = json!([]);
    login["responses"]["200"]["headers"]["Set-Cookie"] = json!({"schema":{"type":"string"}});
    let mut profile = operation(
        "profile",
        "读取当前管理账号",
        &[],
        None,
        reference("Account"),
    );
    profile["security"] = json!([{"sessionCookie":[]}]);
    let mut logout = operation(
        "logout",
        "结束当前管理会话",
        &[&write],
        None,
        json!({
            "type":"object","required":["ok"],"properties":{"ok":{"type":"boolean"}}
        }),
    );
    logout["security"] = json!([{"sessionCookie":[]}]);
    logout["responses"]["200"]["headers"]["Set-Cookie"] = json!({"schema":{"type":"string"}});
    let mut event_stream = operation(
        "followEvents",
        "订阅管理快照",
        &[&project, &cursor],
        None,
        json!({}),
    );
    event_stream["responses"]["200"]["content"] = json!({"text/event-stream":{
        "schema":{"type":"string"}, "example":"event: snapshot\nid: epoch:1\ndata: {\"status\":{},\"devices\":[],\"mappings\":[]}\n\n"
    }});
    event_stream["description"] = json!(
        "snapshot 与 reset 携带 Snapshot。重连以 reset 重建视图。current 表示内容未变。access_changed 通知权限失效，snapshot_limit 指示使用普通查询接口。"
    );
    let mut log_stream = operation(
        "followDeviceLogs",
        "按游标跟随设备日志",
        &[&device, &project, &cursor],
        None,
        json!({}),
    );
    log_stream["responses"]["200"]["content"] = json!({"text/event-stream":{
        "schema":{"type":"string"},"example":"event: log_snapshot\nid: 0\ndata: {\"items\":[],\"latest_cursor\":\"0\"}\n\n"
    }});
    log_stream["description"] = json!(
        "省略 Last-Event-ID 时返回最近日志。断线后以十进制游标续接保留窗口，已裁剪条数在 pruned_since_after 中返回。"
    );
    let mut submit = operation(
        "submitMappingChange",
        "按版本提交映射变更",
        &[&project, &write],
        Some(json!({
            "type":"object","required":["mapping","expected_revision"],
            "properties":{"mapping":reference("MappingInput"),"expected_revision":reference("Decimal")}
        })),
        reference("MappingChange"),
    );
    submit["responses"]["202"] = json!({"description":"已保存并等待设备确认","content":{
        "application/json":{"schema":reference("MappingChange")}
    }});
    let mut document = json!({
        "openapi":"3.1.0",
        "info":{"title":"xigexb-tunnel 管理 API","version":env!("CARGO_PKG_VERSION"),"description":"管理会话、项目授权、映射、安全组、流量与任务、告警通知、证书材料轮换和实时推送。数据库预检、备份与迁移由 server CLI 提供。"},
        "servers":[{"url":"/api/v1"}],
        "security":[{"sessionCookie":[]},{"serviceToken":[]}],
        "paths":{
            "/login":{"post":login},
            "/logout":{"post":logout},
            "/me":{"get":profile},
            "/status":{"get":operation("gatewayStatus", "读取网关状态", &[&project], None, reference("Status"))},
            "/devices":{"get":operation("listDevices", "列出当前空间设备", &[&project], None, array("Device"))},
            "/mappings":{
                "get":operation("listMappings", "列出当前空间映射", &[&project], None, array("Mapping")),
                "post":operation("createMapping", "创建映射", &[&project,&write], Some(reference("MappingInput")), reference("Mapping"))
            },
            "/mappings/{path}":{
                "patch":operation("setMappingEnabled", "启用或停用映射", &[&project,&write,&mapping_path], Some(json!({
                    "type":"object","required":["enabled"],"properties":{"enabled":{"type":"boolean"}}
                })), reference("MappingChange")),
                "delete":operation("deleteMapping", "删除映射", &[&project,&write,&mapping_path], None, json!({
                    "type":"object","properties":{"deleted":{"type":"boolean"},"operation_id":nullable("string")}
                }))
            },
            "/mapping-changes":{"post":submit},
            "/mapping-changes/{id}":{"get":operation("mappingChange", "查询映射变更进度", &[&project,&operation_id], None, reference("MappingChange"))},
            "/events":{"get":event_stream},
            "/devices/{device}/logs/events":{"get":log_stream}
        },
        "components": {
            "securitySchemes":{
                "sessionCookie":{"type":"apiKey","in":"cookie","name":"xigexb_session"},
                "serviceToken":{"type":"http","scheme":"bearer","description":"授权项目的服务账号凭据"}
            },
            "schemas": schemas()
        }
    });
    access::register(&mut document);
    security::register(&mut document);
    history::register(&mut document);
    notifications::register(&mut document);
    rotation::register(&mut document);
    Json(document)
}

fn reference(name: &str) -> Value {
    json!({"$ref":format!("#/components/schemas/{name}")})
}

fn array(name: &str) -> Value {
    json!({"type":"array","items":reference(name)})
}

fn nullable(kind: &str) -> Value {
    json!({"type":[kind,"null"]})
}

fn parameter(name: &str, location: &str, required: bool, schema: Value) -> Value {
    json!({"name":name,"in":location,"required":required,"schema":schema})
}

fn operation(
    id: &str,
    title: &str,
    params: &[&Value],
    body: Option<Value>,
    result: Value,
) -> Value {
    let mut op = json!({
        "operationId":id,"summary":title,"parameters":params,
        "responses":{
            "200":{"description":"操作成功","content":{"application/json":{"schema":result}}},
            "400":error("请求参数无效或操作校验失败"),
            "401":error("会话缺失、过期或服务凭据无效"),
            "403":error("权限不足、首次登录待改密或请求缺少写入安全标头"),
            "404":error("资源不可见或不存在"),
            "409":error("资源状态、版本或绑定关系产生冲突"),
            "default":{"description":"输入无效、授权失败、资源不存在或操作冲突","content":{
                "application/json":{"schema":reference("Error")},"text/plain":{"schema":{"type":"string"}}
            }}
        }
    });
    if let Some(body) = body {
        op["requestBody"] = json!({"required":true,"content":{"application/json":{"schema":body}}});
    }
    op
}

#[derive(Clone, Copy)]
enum Access {
    Read,
    Write,
    ProjectSessionWrite,
    AccountRead,
    AccountWrite,
    OwnerRead,
    OwnerWrite,
    AdminRead,
    AdminWrite,
}

impl Access {
    fn operation(
        self,
        id: &str,
        title: &str,
        params: &[Value],
        body: Option<Value>,
        response: Value,
    ) -> Value {
        use Access::*;
        let mut parameters: Vec<_> = params.iter().collect();
        let project = parameter("X-Xigexb-Project", "header", false, uuid_schema());
        let write = parameter(
            "X-Xigexb-Request",
            "header",
            true,
            json!({"type":"string","enum":["1"]}),
        );
        if matches!(self, Read | Write | ProjectSessionWrite) {
            parameters.push(&project);
        }
        if matches!(
            self,
            Write | ProjectSessionWrite | AccountWrite | OwnerWrite | AdminWrite
        ) {
            parameters.push(&write);
        }
        let mut result = operation(id, title, &parameters, body, response);
        if !matches!(self, Read | Write) {
            result["security"] = json!([{"sessionCookie":[]}]);
        }
        result["description"] = json!(match self {
            Read => "需要资源读取权限，凭据与资源范围受所属账号及项目限制。",
            Write => "需要资源配置权限，凭据与资源范围受所属账号及项目限制。",
            ProjectSessionWrite => "需要管理会话、资源配置权限及当前账号密码。",
            AccountRead => "需要可访问管理资源的登录会话。",
            AccountWrite => "需要具有配置权限的登录会话。",
            OwnerRead | OwnerWrite => "仅项目所有者的登录会话可以访问。",
            AdminRead | AdminWrite => "仅系统管理员的登录会话可以访问。",
        });
        result
    }
}

fn error(description: &str) -> Value {
    json!({"description":description,"content":{
        "application/json":{"schema":reference("Error")}, "text/plain":{"schema":{"type":"string"}}
    }})
}

fn success(mut operation: Value, status: &str, description: &str) -> Value {
    let response = operation["responses"]["200"].take();
    if let Some(responses) = operation["responses"].as_object_mut() {
        responses.remove("200");
    }
    operation["responses"][status] = if status == "204" {
        json!({"description":description})
    } else {
        let mut response = response;
        response["description"] = json!(description);
        response
    };
    operation
}

fn object(required: &[&str], properties: Value) -> Value {
    json!({"type":"object","required":required,"properties":properties})
}

fn uuid_schema() -> Value {
    json!({"type":"string","format":"uuid"})
}

fn path_uuid(name: &str) -> Value {
    parameter(name, "path", true, uuid_schema())
}

fn schemas() -> Value {
    json!({
        "Decimal":{"type":"string","pattern":"^[0-9]+$","description":"十进制字符串，保留整数精度"},
        "Error":{"type":"object","required":["error"],"properties":{
            "error":{"type":"string"},"code":{"type":"string","pattern":"^[a-z][a-z0-9_]*$"},
            "trace_id":uuid_schema(),"field_errors":{"type":"object","description":"通用 ApiError 当前返回空对象；局部自定义错误可能只含 error 和对应资源状态"}
        }},
        "OperationId":object(&["operation_id"], json!({"operation_id":uuid_schema()})),
        "Ok":object(&["ok"], json!({"ok":{"type":"boolean"}})),
        "Account":{"type":"object","required":["username","role","must_change"],"properties":{
            "username":{"type":"string"},"role":{"type":"string"},"must_change":{"type":"boolean"}
        }},
        "Status":{"type":"object","required":["online","upload","download"],"additionalProperties":true,"properties":{
            "online":{"type":"integer","minimum":0},"upload":reference("Decimal"),"download":reference("Decimal")
        }},
        "Device":{"type":"object","required":["id","label","role","online"],"additionalProperties":true,"properties":{
            "id":{"type":"string","format":"uuid"},"label":{"type":"string"},"role":{"type":"string","enum":["provider","visitor"]},
            "online":{"type":"boolean"}
        }},
        "MappingInput":{"type":"object","required":["path","label","kind","provider","target","enabled"],"properties":{
            "path":{"type":"string"},"label":{"type":"string"},"kind":{"type":"string","enum":["tcp","udp","stcp","sudp","xtcp"]},
            "provider":{"type":"string","format":"uuid"},"visitor":{"type":"string","format":"uuid"},
            "target":{"type":"string"},"enabled":{"type":"boolean"},"port":{"type":"integer","minimum":1,"maximum":65535},
            "udp_policy":{"type":"object","required":["responses","timeout_ms"],"properties":{
                "responses":{"type":"integer"},"timeout_ms":{"type":"integer"}
            }},
            "proxy_protocol":{"enum":["v1","v2",null]},"relay_protocol":{"enum":["tcp","kcp","quic","websocket","wss",null]},
            "relay_compression":{"type":["boolean","null"]}
        }},
        "Mapping":{"allOf":[reference("MappingInput"), reference("MappingChange")],"additionalProperties":true},
        "MappingChange":{"type":"object","additionalProperties":true,"properties":{
            "desired_revision":{"anyOf":[reference("Decimal"),{"type":"null"}]},
            "applied_revision":{"anyOf":[reference("Decimal"),{"type":"null"}]},
            "operation_id":nullable("string"),"config_state":nullable("string"),"config_error":nullable("string")
        }},
        "Snapshot":{"type":"object","required":["status","devices","mappings"],"properties":{
            "status":reference("Status"),"devices":array("Device"),"mappings":array("Mapping")
        }}
    })
}
