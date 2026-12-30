//! 描述管理台与自动化客户端使用的操作契约。

mod access;
mod acme;
mod appearance;
mod availability;
mod backup;
mod client_deployment;
mod compat_clients;
mod core;
mod credentials;
mod ddns;
mod download_proxy;
mod firewall;
mod geox;
mod history;
mod ingress;
mod login_captcha;
mod login_security;
mod mappings;
#[path = "openapi/monitoring/runtime.rs"]
mod monitor_runtime;
mod notifications;
mod operations;
mod ports;
mod role_permissions;
mod rotation;
mod route_ingress;
mod security;
mod system_logs;
mod waf;
mod webterminal;

use axum::Json;
use serde_json::{Value, json};

pub(super) async fn document() -> Json<Value> {
    Json(openapi_document())
}

/// 构建与 HTTP 端点一致的 OpenAPI 文档，供离线导出与类型生成使用。
pub fn openapi_document() -> Value {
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
    let client = parameter(
        "client",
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
            "properties":{
                "username":{"type":"string"},"password":{"type":"string","format":"password"},
                "captcha":object(&["challenge_id","answer"], json!({
                    "challenge_id":uuid_schema(),
                    "answer":{"type":"string","pattern":"^[0-9]{6}$"}
                })),
                "code":credentials::totp_code(),
                "recovery_code":{"type":"string","maxLength":80,"writeOnly":true},
                "reset_two_factor":{"type":"boolean","description":"使用恢复码登录时同时清除旧验证器和剩余恢复码"}
            }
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
        json!({
            "allOf": [reference("Account"), object(&["two_factor_enabled"], json!({
                "two_factor_enabled":{"type":"boolean"},
                "server_version": {"type":"string","description":"完成首次密码更新后返回的服务端运行版本"}
            }))]
        }),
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
    logout["security"] = json!([{"sessionCookie":[]},{}]);
    logout["responses"]["200"]["headers"]["Set-Cookie"] = json!({"schema":{"type":"string"}});
    let mut event_stream = operation("followEvents", "订阅管理快照", &[&cursor], None, json!({}));
    event_stream["responses"]["200"]["content"] = json!({"text/event-stream":{
        "schema":{"type":"string"}, "example":"event: snapshot\nid: epoch:1\ndata: {\"status\":{\"online\":0,\"work_latency\":null,\"native\":null,\"route_metrics\":{},\"upload\":\"0\",\"download\":\"0\",\"udp_active\":0,\"datagrams_up\":\"0\",\"datagrams_down\":\"0\"},\"clients\":[],\"mappings\":[]}\n\n"
    }});
    event_stream["description"] = json!(
        "snapshot 与 reset 携带 Snapshot。重连以 reset 重建视图。current 表示内容未变。access_changed 通知权限失效，snapshot_limit 指示使用普通查询接口。"
    );
    let mut log_stream = operation(
        "followDeviceLogs",
        "按游标跟随设备日志",
        &[&client, &cursor],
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
        &[&write],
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
        "info":{"title":"xigexb-tunnel 管理 API","version":"v1","description":"管理会话、账号授权、业务入口、映射、安全组、流量和任务、告警通知、证书材料轮换、系统备份及实时推送。数据库检查与 SQLite 快照由 server CLI 提供。"},
        "servers":[{"url":"/api/v1"}],
        "security":[{"sessionCookie":[]}],
        "paths":{
            "/login":{"post":login},
            "/logout":{"post":logout},
            "/me":{"get":profile},
            "/system/latest-release":{"get":operation("latestRelease", "查询最新稳定发布", &[], None, object(
                &["tag_name", "html_url"], json!({
                    "tag_name":{"type":"string"},
                    "name":{"type":["string","null"]},
                    "html_url":{"type":"string","format":"uri"}
                })
            ))},
            "/status":{"get":operation("gatewayStatus", "读取网关状态", &[], None, reference("Status"))},
            "/clients":{
                "get":operation("listClients", "分页查询当前账号可见的客户端", &[&parameter("keyword", "query", false, json!({"type":"string","maxLength":128})),
                    &parameter("status", "query", false, json!({"enum":["online","offline"]})),
                    &parameter("client_type", "query", false, reference("ClientType")),
                    &parameter("page", "query", false, json!({"type":"integer","minimum":1,"default":1})),
                    &page_size_parameter()], None, reference("ClientPage")),
                "post":Access::Write.operation("createClient", "添加客户端并生成客户端密钥和证书", &[], Some(object(
                    &["label"],json!({"label":{"type":"string","minLength":1,"maxLength":120},"note":{"type":"string","maxLength":360},
                    "apply_global_security_group":{"type":"boolean","default":true,"description":"是否应用普通全局安全组"},"client_type":reference("ClientType"),"access":reference("ClientAccessInput")}))),
                    object(&["id"],json!({"id":uuid_schema()})))
            },
            "/clients/options":{"get":operation("getClientOptions", "列出可见的客户端选项", &[], None, array("Client"))},
            "/clients/types":{"get":operation("listClientTypes", "列出已启用的客户端类型", &[], None, object(&["types"],json!({"types":array("ClientType")})))},
            "/mappings":{
                "get":operation("listMappings", "列出当前账号可见的映射", &[], None, array("Mapping")),
                "post":operation("createMapping", "创建映射", &[&write], Some(reference("MappingInput")), reference("Mapping"))
            },
            "/mappings/{path}":{
                "patch":operation("setMappingEnabled", "启用映射，或立即停用及按期排空连接", &[&write,&mapping_path], Some(reference("MappingToggleInput")), reference("MappingToggleResult")),
                "delete":operation("deleteMapping", "删除映射", &[&write,&mapping_path], None, json!({
                    "type":"object","properties":{"deleted":{"type":"boolean"},"operation_id":nullable("string")}
                }))
            },
            "/mapping-changes":{"post":submit},
            "/mapping-changes/{id}":{"get":operation("mappingChange", "查询映射变更进度", &[&operation_id], None, reference("MappingChange"))},
            "/events":{"get":event_stream},
            "/clients/{client}/logs/events":{"get":log_stream}
        },
        "components": {
            "securitySchemes":{
                "sessionCookie":{"type":"apiKey","in":"cookie","name":"xigexb_session"}
            },
            "schemas": core::schemas()
        }
    });
    access::register(&mut document);
    client_deployment::register(&mut document);
    appearance::register(&mut document);
    download_proxy::register(&mut document);
    geox::register(&mut document);
    ports::register(&mut document);
    ingress::register(&mut document);
    acme::register(&mut document);
    availability::register(&mut document);
    route_ingress::register(&mut document);
    ddns::register(&mut document);
    firewall::register(&mut document);
    mappings::register(&mut document);
    operations::register(&mut document);
    monitor_runtime::register(&mut document);
    security::register(&mut document);
    history::register(&mut document);
    notifications::register(&mut document);
    rotation::register(&mut document);
    backup::register(&mut document);
    compat_clients::register(&mut document);
    credentials::register(&mut document, &write);
    login_captcha::register(&mut document, &write);
    login_security::register(&mut document, &write);
    role_permissions::register(&mut document, &write);
    system_logs::register(&mut document, &write);
    webterminal::register(&mut document);
    waf::register(&mut document);
    document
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

/// 常规列表的分页查询参数。游标批次和导出上限由对应接口单独声明。
fn page_size_parameter() -> Value {
    parameter(
        "page_size",
        "query",
        false,
        json!({"type":"integer","minimum":1,"maximum":100,"default":crate::DEFAULT_PAGE_SIZE}),
    )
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
    SessionWrite,
    AccountRead,
    AccountWrite,
    MaintenanceRead,
    MaintenanceWrite,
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
        let write = parameter(
            "X-Xigexb-Request",
            "header",
            true,
            json!({"type":"string","enum":["1"]}),
        );
        if matches!(
            self,
            Write | SessionWrite | AccountWrite | MaintenanceWrite | AdminWrite
        ) {
            parameters.push(&write);
        }
        let mut result = operation(id, title, &parameters, body, response);
        result["description"] = json!(match self {
            Read => "需要资源读取权限，凭据与资源范围受所属账号限制。",
            Write => "需要资源配置权限，凭据与资源范围受所属账号限制。",
            SessionWrite => "需要管理会话、资源配置权限及当前账号密码。",
            AccountRead => "需要可访问管理资源的登录会话。",
            AccountWrite => "需要具有配置权限的登录会话。",
            MaintenanceRead | MaintenanceWrite => "需要系统管理员或运维角色的登录会话。",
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
