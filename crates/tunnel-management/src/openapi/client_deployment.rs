//! 客户端部署配置预览和配套文件下载协议。
//! author: xigexb
//! data: 2026-12-12T13:48:03+08:00
//! since: 0.0.2

use super::{Access, object, path_uuid};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let device = path_uuid("id");
    let port = json!({"type":"integer","minimum":1,"maximum":65535});
    let text = json!({"type":"string"});
    let transport = json!({"type":"string","enum":["tcp","websocket","wss","kcp","quic"]});
    let proxy = object(
        &["name", "type", "local_host", "local_port", "remote_port"],
        json!({
            "name":text,"type":{"enum":["tcp","udp"]},"local_host":text,"local_port":port,
            "remote_port":{"type":"integer","minimum":0,"maximum":65535}
        }),
    );
    let legacy = object(
        &["index", "client_id"],
        json!({"index":{"type":"integer","minimum":0},"client_id":text}),
    );
    let options = object(
        &[
            "host",
            "port",
            "web_port",
            "legacy_neutrino",
            "frp_transports",
            "neutrino_tls",
            "neutrino_plain",
            "neutrino_revision",
        ],
        json!({
            "host":text,"port":port,"web_port":port,"legacy_neutrino":{"type":"array","items":legacy},
            "frp_transports":{"type":"array","items":transport},"neutrino_tls":{"type":"boolean"},"neutrino_plain":{"type":"boolean"},
            "neutrino_revision":{"type":"integer"}
        }),
    );
    let paths = &mut document["paths"];
    paths["/clients/{id}/deployment/options"]["get"] = Access::Read.operation(
        "clientDeploymentOptions",
        "读取所选客户端的部署入口及兼容凭据标识",
        std::slice::from_ref(&device),
        None,
        options,
    );
    let request = object(
        &["artifact"],
        json!({
            "artifact":{"enum":["preview","file","bundle"]},"file":text,"host":text,"port":port,
            "web_port":port,"tls":{"type":"boolean"},"transport":transport,"proxies":{"type":"array","items":proxy},
            "jks_password":{"type":"string","writeOnly":true},"legacy_index":{"type":"integer","minimum":0},"revision":{"type":"integer"}
        }),
    );
    let preview = object(
        &["filename", "config", "files", "host", "port"],
        json!({"filename":text,"config":text,"files":{"type":"array","items":text},"host":text,"port":port}),
    );
    let mut op = Access::SessionWrite.operation(
        "exportClientDeployment",
        "预览配置、下载所选文件或部署 ZIP",
        &[device],
        Some(request),
        preview,
    );
    let content = &mut op["responses"]["200"]["content"];
    for mime in ["application/octet-stream", "application/zip"] {
        content[mime] = json!({"schema":{"type":"string","format":"binary"}});
    }
    paths["/clients/{id}/deployment"]["post"] = op;
}
