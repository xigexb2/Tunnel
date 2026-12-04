//! GeoX 下载配置、更新进度和默认值。

use super::{Access, error, nullable, object, reference};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let schemas = &mut document["components"]["schemas"];
    let url = json!({"type":"string","format":"uri","maxLength":2048});
    schemas["GeoXUrls"] = object(
        &["geoip", "geosite", "mmdb", "asn"],
        json!({"geoip":url,"geosite":url,"mmdb":url,"asn":url}),
    );
    schemas["GeoXSettings"] = object(
        &["enabled", "auto_update", "update_interval_minutes", "urls"],
        json!({
            "enabled":{"type":"boolean","default":true},
            "auto_update":{"type":"boolean","default":true},
            "update_interval_minutes":{"type":"integer","minimum":30,"default":1440},
            "urls":reference("GeoXUrls"),
            "proxy_id":nullable("string")
        }),
    );
    schemas["GeoXStatus"] = object(
        &[
            "updating",
            "last_success_at",
            "last_attempt_at",
            "error",
            "ready",
        ],
        json!({
            "updating":{"type":"boolean"},"ready":{"type":"boolean"},
            "last_success_at":nullable("integer"),"last_attempt_at":nullable("integer"),"error":nullable("string")
        }),
    );
    schemas["GeoXView"] = object(
        &["settings", "defaults", "status"],
        json!({"settings":reference("GeoXSettings"),"defaults":reference("GeoXSettings"),"status":reference("GeoXStatus")}),
    );
    let mut update = Access::AdminWrite.operation(
        "requestGeoXUpdate",
        "启动 GeoX 后台更新",
        &[],
        None,
        reference("GeoXView"),
    );
    update["responses"]["409"] = error("GeoX 已禁用或正在更新");
    document["paths"]["/geox"] = json!({
        "get":Access::AdminRead.operation("getGeoX","读取 GeoX 数据设置和更新状态",&[],None,reference("GeoXView")),
        "put":Access::AdminWrite.operation("saveGeoX","保存 GeoX 下载设置",&[],Some(reference("GeoXSettings")),reference("GeoXView"))
    });
    document["paths"]["/geox/update"] = json!({"post":update});
}
