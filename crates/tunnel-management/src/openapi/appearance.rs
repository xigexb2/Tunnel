//! 管理台外观配置及自定义图片接口。

use super::{Access, error, nullable, object, operation, parameter, reference};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    register_schemas(&mut document["components"]["schemas"]);
    let paths = &mut document["paths"];
    let mut read = operation(
        "getConsoleAppearance",
        "读取管理台外观",
        &[],
        None,
        reference("ConsoleAppearance"),
    );
    read["security"] = json!([]);

    let mut write = Access::AdminWrite.operation(
        "setConsoleAppearance",
        "按版本保存管理台外观",
        &[],
        Some(reference("ConsoleAppearanceUpdate")),
        reference("ConsoleAppearance"),
    );
    write["description"] = json!(
        "仅个人空间的系统管理员可以修改全局外观。图片字段省略时保留现有图片，传入 null 时恢复默认。"
    );
    write["responses"]["409"] = error("外观配置已被更新，请重新读取配置版本");
    write["responses"]["413"] = error("请求体超过 1,028,104 字节");
    write["responses"]["422"] = error("请求字段类型或图片格式枚举无效");
    paths["/appearance"] = json!({"get":read,"put":write});
    paths["/appearance/assets/{asset}"] = json!({"get":asset_operation()});
}

fn register_schemas(schemas: &mut Value) {
    let name = json!({"type":"string","minLength":1,"maxLength":48,
        "description":"去除首尾空白后的站名","default":"Xigexb Tunnel"});
    let revision = json!({"type":"string","description":"外观配置版本，保存时使用最近读取的版本"});
    let asset_url = nullable("string");
    schemas["ConsoleAppearance"] = object(
        &[
            "site_name",
            "version",
            "revision",
            "logo",
            "logo_dark",
            "favicon",
        ],
        json!({
            "site_name":name,"revision":revision,
            "version":{"type":"string","description":"不带 v 前缀的构建版本"},
            "logo":asset_url,"logo_dark":asset_url,"favicon":asset_url
        }),
    );
    schemas["ConsoleAppearanceUpdate"] = object(
        &["site_name", "revision"],
        json!({
            "site_name":name,"revision":revision,
            "logo":upload(&["svg", "png"]),"logo_dark":upload(&["svg", "png"]),
            "favicon":upload(&["ico"])
        }),
    );
}

fn upload(formats: &[&str]) -> Value {
    let image = object(
        &["format", "data"],
        json!({
            "format":{"type":"string","enum":formats},
            "data":{"type":"string","contentEncoding":"base64","minLength":1,"maxLength":341336,
                "description":"标准 Base64 图片数据，解码后最多 250 KiB"}
        }),
    );
    json!({"anyOf":[image,{"type":"null"}]})
}

fn asset_operation() -> Value {
    let asset = parameter(
        "asset",
        "path",
        true,
        json!({"type":"string","enum":["logo","logo-dark","favicon"]}),
    );
    let version = parameter(
        "v",
        "query",
        false,
        json!({"type":"string","description":"用于刷新浏览器缓存的外观配置版本"}),
    );
    let binary = json!({"schema":{"type":"string","format":"binary"}});
    let mut read = operation(
        "getConsoleAppearanceAsset",
        "读取管理台自定义图片",
        &[&asset, &version],
        None,
        json!({}),
    );
    read["security"] = json!([]);
    read["responses"]["200"]["content"] = json!({
        "image/svg+xml":binary,"image/png":binary,"image/x-icon":binary
    });
    read["responses"]["404"] = error("未配置此自定义图片");
    read
}
