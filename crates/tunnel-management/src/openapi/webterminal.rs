//! Web 终端管理接口的 OpenAPI 描述。

use super::{Access, object, operation, parameter, path_uuid, reference, uuid_schema};
use serde_json::{Value, json};

fn origin_schema() -> Value {
    json!({
        "type":"string",
        "minLength":8,
        "maxLength":512,
        "pattern":r"^https?://(?:\[[0-9A-Fa-f:.]+\]|[^/?#:@\s]+)(?::[0-9]{1,5})?$",
        "description":"必须与浏览器 Origin 完全一致，并通过服务端规范化校验。仅允许 http 或 https，禁止凭据、路径、查询参数、片段和显式默认端口。"
    })
}

/// 注册 Web 终端票据和会话使用的共享数据结构。
pub(super) fn schemas(schemas: &mut Value) {
    schemas["WebTerminalTicketInput"] = object(
        &["mapping", "origin"],
        json!({
            "mapping":{"type":"string","minLength":1,"maxLength":128},
            "origin":origin_schema()
        }),
    );
    schemas["WebTerminalTicket"] = object(
        &[
            "id",
            "subject",
            "mapping",
            "expires_at",
            "nonce",
            "origin",
            "mac",
        ],
        json!({
            "id":uuid_schema(),
            "subject":{"type":"string"},
            "mapping":{"type":"string"},
            "expires_at":{"type":"integer"},
            "nonce":{"type":"string"},
            "origin":{"type":"string"},
            "mac":{"type":"string"}
        }),
    );
    schemas["WebTerminalTicketResponse"] = object(
        &["ticket", "expires_at", "frame_bytes", "sftp"],
        json!({
            "ticket":reference("WebTerminalTicket"),
            "expires_at":{"type":"integer"},
            "frame_bytes":{"type":"integer","minimum":1024,"maximum":1048576},
            "sftp":{"type":"boolean","const":false}
        }),
    );
    schemas["WebTerminalSessionInput"] = object(
        &["ticket"],
        json!({"ticket":reference("WebTerminalTicket")}),
    );
}

pub(super) fn register(document: &mut Value) {
    let paths = document["paths"].as_object_mut().expect("OpenAPI paths");
    let origin = parameter("Origin", "header", true, origin_schema());
    paths.insert(
        "/web-terminal/tickets".into(),
        json!({
            "post": Access::Read.operation(
                "issueWebTerminalTicket",
                "签发一次性 Web 终端票据",
                &[origin.clone()],
                Some(reference("WebTerminalTicketInput")),
                reference("WebTerminalTicketResponse")
            )
        }),
    );
    let ticket_id = path_uuid("id");
    paths.insert(
        "/web-terminal/tickets/{id}".into(),
        json!({
            "delete": Access::Read.operation(
                "revokeWebTerminalTicket",
                "撤销当前账号的 Web 终端票据",
                &[ticket_id],
                None,
                object(&["revoked"], json!({"revoked":{"type":"boolean"}}))
            )
        }),
    );
    let ticket = parameter(
        "ticket",
        "query",
        true,
        json!({
            "type":"string",
            "description":"URL 编码后的完整 WebTerminalTicket JSON"
        }),
    );
    let mut session = operation(
        "openWebTerminalSession",
        "校验票据并建立 WebSocket Web 终端会话",
        &[&origin, &ticket],
        None,
        json!({"type":"string","description":"成功时返回 WebSocket 101 Switching Protocols"}),
    );
    session["responses"]["101"] = json!({"description":"WebSocket 已连接并桥接到原生 TCP 映射"});
    session["responses"]
        .as_object_mut()
        .expect("OpenAPI responses")
        .remove("200");
    paths.insert("/web-terminal/session".into(), json!({"get": session}));
}
