//! 设备运行扩展的请求与已应用状态。

use super::super::{Access, nullable, object, path_uuid, reference};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let id = [path_uuid("id")];
    let proxy = object(
        &["name", "proxy_type", "remote_addr"],
        json!({
            "name": {"type":"string"},
            "proxy_type": {"type":"string"},
            "remote_addr": {"type":"string","description":"注册成功的公开地址，私有代理允许为空"}
        }),
    );
    document["paths"]["/clients/{id}/frp-proxies"] = json!({
        "get": Access::Read.operation("frpClientProxies", "读取本账号 FRP 客户端已注册的运行代理", &id, None,
            object(&["items"], json!({"items":{"type":"array","items":proxy}})))
    });
    document["paths"]["/clients/{id}/runtime-extensions"] = json!({
        "get":Access::Read.operation("deviceRuntimeExtensions","读取设备插件、虚拟网络和生效版本",&id,None,reference("DeviceRuntimeExtensions")),
        "put":Access::Write.operation("setDeviceRuntimeExtensions","按版本发布设备插件和虚拟网络配置",&id,Some(object(
            &["expected_revision","profile"],json!({
                "expected_revision":reference("Decimal"),"profile":reference("DeviceRuntimeProfile")
            })
        )),reference("DeviceRuntimeExtensions"))
    });

    let schemas = &mut document["components"]["schemas"];
    schemas["DeviceRuntimeExtensions"] = object(
        &[
            "revision",
            "profile",
            "applied_revision",
            "applied",
            "operation_id",
        ],
        json!({
            "revision":reference("Decimal"),"profile":reference("DeviceRuntimeProfile"),"applied_revision":reference("Decimal"),
            "applied":{"type":"boolean"},"operation_id":nullable("string")
        }),
    );
    schemas["DeviceRuntimeProfile"] = object(
        &[],
        json!({
            "plugins":{"type":"array","maxItems":16,"items":reference("DevicePlugin"),"default":[]},
            "virtual_networks":{"type":"array","maxItems":16,"items":reference("DeviceVirtualNetwork"),"default":[]}
        }),
    );
    schemas["DevicePlugin"] = plugin();
    schemas["DeviceVirtualNetwork"] = virtual_network();
}

fn variant(tag: &str, kind: &str, required: &[&str], mut fields: Value) -> Value {
    fields[tag] = json!({"const":kind});
    let mut keys = vec![tag];
    keys.extend_from_slice(required);
    let mut schema = object(&keys, fields);
    schema["additionalProperties"] = json!(false);
    schema
}

fn plugin() -> Value {
    let socket_address = json!({"type":"string","description":"带端口的套接字地址"});
    let asset = json!({"type":"string","description":"设备已配置的本机资产路径"});
    let targets = json!({"type":"object","additionalProperties":socket_address});
    let headers = json!({"type":"object","additionalProperties":{"type":"string"}});
    let mut variants = vec![
        variant(
            "type",
            "static_file",
            &["listen", "local_path"],
            json!({
                "listen":socket_address,"local_path":asset,"strip_prefix":{"type":"string","default":""},
                "directory_listing":{"type":"boolean","default":false},
                "http_user":nullable("string"),"http_password_file":nullable("string")
            }),
        ),
        variant(
            "type",
            "unix_domain_socket",
            &["listen", "unix_path"],
            json!({
                "listen":socket_address,"unix_path":asset
            }),
        ),
        variant(
            "type",
            "http_proxy",
            &[
                "listen",
                "http_user",
                "http_password_file",
                "allowed_targets",
            ],
            json!({
                "listen":socket_address,"http_user":{"type":"string"},"http_password_file":asset,"allowed_targets":targets
            }),
        ),
        variant(
            "type",
            "socks5",
            &["listen", "username", "password_file", "allowed_targets"],
            json!({
                "listen":socket_address,"username":{"type":"string"},"password_file":asset,"allowed_targets":targets,
                "allow_bind":{"type":"boolean","default":false},"allow_udp":{"type":"boolean","default":false}
            }),
        ),
    ];
    for (kind, terminates_tls, uses_upstream_tls) in [
        ("http2http", false, false),
        ("http2https", false, true),
        ("https2http", true, false),
        ("https2https", true, true),
        ("tls2raw", true, false),
    ] {
        let mut required = vec!["listen", "upstream"];
        let mut fields = json!({"listen":socket_address,"upstream":socket_address});
        if kind != "tls2raw" {
            fields["rewrite_host"] = nullable("string");
            fields["request_headers"] = headers.clone();
        }
        if terminates_tls {
            required.extend(["tls_cert_file", "tls_key_file"]);
            fields["tls_cert_file"] = asset.clone();
            fields["tls_key_file"] = asset.clone();
        }
        if uses_upstream_tls {
            required.extend(["tls_server_name", "tls_ca_file"]);
            fields["tls_server_name"] = json!({"type":"string"});
            fields["tls_ca_file"] = asset.clone();
        }
        variants.push(variant("type", kind, &required, fields));
    }
    json!({"oneOf":variants})
}

fn virtual_network() -> Value {
    let ip = json!({"type":"string","description":"IPv4 或 IPv6 地址"});
    let key = json!({"type":"string","description":"本机虚拟网络密钥文件路径"});
    json!({"oneOf":[
        variant("role","provider",&["local_ip","destination_ip","key_file","listen"],json!({
            "local_ip":ip,"destination_ip":ip,"key_file":key,"listen":{"type":"string"}
        })),
        variant("role","visitor",&["local_ip","destination_ip","key_file","path"],json!({
            "local_ip":ip,"destination_ip":ip,"key_file":key,"path":{"type":"string"}
        }))
    ]})
}
