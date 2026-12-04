//! 系统下载代理、备用链及连通性检测接口。

use super::{Access, array, error, nullable, object, parameter, path_uuid, reference, uuid_schema};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    register_schemas(&mut document["components"]["schemas"]);
    let paths = &mut document["paths"];
    let read = Access::AdminRead;
    let write = Access::AdminWrite;
    let proxy = path_uuid("id");
    let output = reference("DownloadProxy");
    let config = reference("DownloadProxyInput");
    paths["/download-proxies"] = json!({
        "get": read.operation("listDownloadProxies", "分页查询系统代理", &[
            query("page", json!({"type":"integer","minimum":1,"default":1})),
            query("page_size", json!({"type":"integer","minimum":1,"maximum":100,"default":20})),
            query("keyword", json!({"type":"string","maxLength":256})),
            query("protocol", protocol()),
            query("status", status()),
            query("sort", json!({"enum":["created_at","name","protocol","status","expires_at","latency_ms"],"default":"created_at"})),
            query("order", json!({"enum":["asc","desc"],"default":"desc"})),
        ], None, reference("DownloadProxyPage")),
        "post": encrypted(write.operation("createDownloadProxy", "添加系统代理", &[], Some(config.clone()), output.clone()))
    });
    paths["/download-proxies/{id}"] = json!({
        "put": encrypted(write.operation("updateDownloadProxy", "更新系统代理", std::slice::from_ref(&proxy), Some(config), output.clone())),
        "delete": write.operation("deleteDownloadProxy", "删除系统代理", std::slice::from_ref(&proxy), None,
            object(&["deleted"], json!({"deleted":{"type":"boolean"}})))
    });
    paths["/download-proxies/import"] = json!({
        "post": encrypted(write.operation("importDownloadProxies", "导入系统代理", &[], Some(reference("DownloadProxyImport")),
            object(&["count"], json!({"count":{"type":"integer","minimum":1,"maximum":256}}))))
    });
    paths["/download-proxies/export"] = json!({
        "get": read.operation("exportDownloadProxies", "导出系统代理配置", &[], None,
            object(&["items"], json!({"items":array("DownloadProxyExport")})))
    });
    for (path, method, title) in [
        (
            "/download-proxies/{id}/test",
            "testDownloadProxy",
            "检测系统代理连通性",
        ),
        (
            "/download-proxies/{id}/quality",
            "checkDownloadProxyQuality",
            "检测系统代理质量",
        ),
    ] {
        let mut operation = write.operation(
            method,
            title,
            std::slice::from_ref(&proxy),
            None,
            output.clone(),
        );
        operation["responses"]["429"] = error("代理检测任务已达到并发上限");
        paths[path] = json!({"post":operation});
    }
}

fn register_schemas(schemas: &mut Value) {
    let mut config = settings();
    config["properties"]["id"] = uuid_schema();
    schemas["DownloadProxyExport"] = with_requirements(config.clone(), &["id"]);
    config["properties"]["password"] = json!({
        "type":["string","null"],"format":"password","maxLength":255,
        "description":"省略时保留已配置的密码，传 null 清除"
    });
    schemas["DownloadProxyInput"] = config;
    schemas["DownloadProxyImport"] = object(
        &[],
        json!({
            "items":{"type":"array","maxItems":256,"items":reference("DownloadProxyInput"),"description":"条目带编号时按编号更新，并可保留备用关系"},
            "urls":{"type":"array","maxItems":20,"items":{"type":"string","format":"uri","maxLength":2048}}
        }),
    );
    schemas["DownloadProxyCheck"] = object(
        &["name", "ok", "latency_ms", "message"],
        json!({
            "name":{"type":"string"},"ok":{"type":"boolean"},"latency_ms":nullable("integer"),"message":{"type":"string"}
        }),
    );
    schemas["DownloadProxyReport"] = object(
        &["tested_at", "checks", "exit_ip", "country_code", "quality"],
        json!({
            "tested_at":unix_time(),"checks":array("DownloadProxyCheck"),
            "exit_ip":nullable("string"),"country_code":country(),"quality":quality(),
        }),
    );
    schemas["DownloadProxy"] = json!({"allOf":[reference("DownloadProxyExport"),object(&[
        "has_password","created_at","updated_at","status","tested_at","latency_ms","exit_ip","country_code","quality","report"
    ],json!({
        "has_password":{"type":"boolean"},"created_at":unix_time(),"updated_at":unix_time(),"status":status(),
        "tested_at":nullable("integer"),"latency_ms":nullable("integer"),"exit_ip":nullable("string"),
        "country_code":country(),"quality":quality(),"report":{"anyOf":[reference("DownloadProxyReport"),{"type":"null"}]}
    }))]});
    schemas["DownloadProxyPage"] = object(
        &["items", "total", "page", "page_size"],
        json!({
            "items":array("DownloadProxy"),"total":{"type":"integer","minimum":0},
            "page":{"type":"integer","minimum":1},"page_size":{"type":"integer","minimum":1,"maximum":100}
        }),
    );
}

fn settings() -> Value {
    object(
        &["name", "protocol", "host", "port"],
        json!({
            "name":{"type":"string","minLength":1,"maxLength":120},"protocol":protocol(),
            "host":{"type":"string","minLength":1,"maxLength":253},"port":{"type":"integer","minimum":1,"maximum":65535},
            "username":nullable("string"),"fallback_id":{"type":["string","null"],"format":"uuid"},
        "expires_at":{"type":["integer","null"],"minimum":1,"maximum":253_402_300_799_u64,"description":"Unix 时间戳（秒），null 为长期有效"},
            "enabled":{"type":"boolean","default":true},
        }),
    )
}

fn with_requirements(mut schema: Value, additional: &[&str]) -> Value {
    if let Some(required) = schema["required"].as_array_mut() {
        required.extend(additional.iter().map(|key| json!(key)));
    }
    schema
}

fn encrypted(mut operation: Value) -> Value {
    let request = &mut operation["requestBody"]["content"]["application/json"];
    request["x-encrypted-payload-schema"] = request["schema"].take();
    request["schema"] = reference("CredentialEnvelope");
    operation
}

fn query(name: &str, schema: Value) -> Value {
    parameter(name, "query", false, schema)
}

fn protocol() -> Value {
    json!({"type":"string","enum":["http","https","socks5","socks5h"]})
}

fn status() -> Value {
    json!({"type":"string","enum":["unknown","available","unavailable","disabled","expired"]})
}

fn quality() -> Value {
    json!({"enum":["excellent","good","fair","poor","unavailable",null]})
}

fn country() -> Value {
    json!({"type":["string","null"],"pattern":"^[A-Z]{2}$","description":"本地 GeoX 数据识别的出口国家或地区代码"})
}

fn unix_time() -> Value {
    json!({"type":"integer","minimum":0,"description":"Unix 时间戳（秒）"})
}
