//! 账号和设备授权接口的管理契约。

use super::credentials::verification;
use super::{Access, array, nullable, object, parameter, path_uuid, reference};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let device = path_uuid("id");
    let username = parameter(
        "username",
        "path",
        true,
        json!({"type":"string","pattern":"^[a-z0-9_-]{3,40}$"}),
    );
    let password = json!({"type":"string","format":"password","writeOnly":true});
    let mut create_account = object(
        &["username", "password"],
        json!({
            "username":{"type":"string","pattern":"^[a-z0-9_-]{3,40}$","not":{"const":"admin"}},
            "password":password
        }),
    );
    create_account["additionalProperties"] = json!(false);
    let mut update_account = verification(
        object(
            &["expected_revision"],
            json!({
                "expected_revision":reference("Decimal"),
                "enabled":nullable("boolean"),
                "reset_password":{"type":["string","null"],"format":"password","writeOnly":true}
            }),
        ),
        "password",
    );
    update_account["additionalProperties"] = json!(false);
    let paths = &mut document["paths"];
    let mut mqtt_profiles = Access::Read.operation(
        "listMqttProfiles",
        "列出可用于添加客户端的 MQTT 接入配置",
        &[],
        None,
        array("MqttProfileSummary"),
    );
    mqtt_profiles["description"] = json!(
        "需要资源配置权限，以及新增设备、创建或编辑映射、管理公网路由中的任一操作权限。仅返回已启用的中继。"
    );
    paths["/mqtt-profiles"]["get"] = mqtt_profiles;
    mqtt_paths(paths, &device);
    paths["/accounts"] = json!({
        "get":Access::AdminRead.operation("listAccounts", "列出平台用户账号", &[], None, array("Account")),
        "post":Access::AdminWrite.operation("createAccount", "创建普通用户并要求首次登录改密", &[], Some(create_account),reference("Account"))
    });
    paths["/password"] = json!({"post":Access::AccountWrite.operation("changePassword", "修改当前登录账号密码并使旧会话失效", &[], Some(verification(object(
        &["password"],json!({"password":password})
    ), "current")),reference("Ok"))});
    paths["/password"]["post"]["description"] =
        json!("需要登录会话。首次登录待改密的账号也可调用。");
    paths["/accounts/{username}"] = json!({
        "patch":Access::AdminWrite.operation("setAccountAccess", "按版本启停普通用户或重置其密码", &[username.clone()], Some(update_account), reference("Account")),
        "delete":Access::AdminWrite.operation("deleteAccount", "删除没有业务资源的账号", &[username], Some(verification(object(&[], json!({})), "password")), reference("Ok"))
    });
    let mut deletion = Access::Write.operation(
        "deleteClient",
        "删除已注册设备",
        std::slice::from_ref(&device),
        None,
        object(&["deleted"], json!({"deleted":{"const":true}})),
    );
    deletion["security"] = json!([{"sessionCookie":[]}]);
    deletion["description"] = json!(
        "需要管理会话和 clients.delete 权限。映射、公网路由或告警规则引用设备时返回 409。删除后设备凭据失效，已连接会话被关闭。"
    );
    let updated = object(&["updated"], json!({"updated":{"const":true}}));
    let mut rename = Access::Write.operation(
        "renameClient",
        "修改客户端名称、备注或全局安全组应用范围",
        std::slice::from_ref(&device),
        Some(object(
            &[],
            json!({"label":{
                "type":"string","minLength":1,"maxLength":120,
                "description":"去除首尾空白后最多 120 个 UTF-8 字节"
            },"note":{"type":"string","maxLength":360,"description":"客户端备注，最多 360 个 UTF-8 字节"},"apply_global_security_group":{"type":"boolean","description":"是否应用普通全局安全组，省略时保留原值"}}),
        )),
        updated.clone(),
    );
    let fields = &mut rename["requestBody"]["content"]["application/json"]["schema"];
    fields["minProperties"] = json!(1);
    fields["additionalProperties"] = json!(false);
    rename["security"] = json!([{"sessionCookie":[]}]);
    rename["description"] = json!(
        "需要管理会话和 clients.configure 权限，仅修改当前账号所属客户端。至少指定一个字段，省略的字段保留原值，空备注表示清除。"
    );
    paths["/clients/{id}"] = json!({"delete":deletion,"patch":rename});
    let mut reveal = Access::SessionWrite.operation(
        "revealClientKey",
        "查看完整设备 key",
        std::slice::from_ref(&device),
        None,
        reference("ClientKey"),
    );
    reveal["description"] =
        json!("需要管理会话和 clients.key 权限。仅查询当前账号可见的设备，成功读取时记录审计。");
    reveal["responses"]["200"]["headers"]["Cache-Control"] =
        json!({"schema":{"type":"string","const":"no-store"}});
    paths["/clients/{id}/key"]["post"] = reveal;
    let mut replace = Access::SessionWrite.operation(
        "replaceClientKey",
        "替换客户端登记密钥",
        std::slice::from_ref(&device),
        Some(verification(
            object(
                &["client_key"],
                json!({"client_key":{
                    "type":"string","pattern":"^[0-9a-f]{64}$","writeOnly":true
                }}),
            ),
            "password",
        )),
        updated,
    );
    replace["description"] = json!(
        "需要管理会话和 clients.key 权限，以及本次操作的当前密码或动态码。仅修改当前账号所属客户端的登记密钥。更换后撤销旧密钥和设备身份，关闭该客户端的既有会话。请用新密钥重新领证或下载新的部署材料。"
    );
    replace["responses"]["409"] = json!({
        "description":"密钥与当前值相同、已被其他客户端使用或该客户端的密钥不可替换",
        "content":{"application/json":{"schema":reference("Error")}}
    });
    paths["/clients/{id}/key"]["put"] = replace;
    let mut download = Access::SessionWrite.operation(
        "downloadClientCertificate",
        "下载客户端证书",
        std::slice::from_ref(&device),
        Some(verification(object(&[], json!({})), "password")),
        json!({"type":"string","format":"binary"}),
    );
    download["description"] = json!(
        "需要管理会话和 clients.key 权限。启用双重验证后每次下载均验证动态码。未启用时验证当前密码，当前会话可在 5 分钟内复用密码验证。ZIP 内含 client.pem、client.key 和 tunnel-ca.pem。"
    );
    download["responses"]["200"]["content"] =
        json!({"application/zip":{"schema":{"type":"string","format":"binary"}}});
    download["responses"]["200"]["headers"] = json!({
        "Cache-Control":{"schema":{"type":"string","const":"no-store"}},
        "Content-Disposition":{"schema":{"type":"string"}}
    });
    download["responses"]["404"] = json!({"description":"当前账号没有该客户端的可下载证书", "content":{"application/json":{"schema":reference("Error")}}});
    download["responses"]["428"] = json!({"description":"需要验证当前账号身份", "content":{"application/json":{"schema":reference("Error")}}});
    let mut recover = download.clone();
    recover["operationId"] = json!("recoverClientCertificate");
    recover["summary"] = json!("签发并下载过期设备证书恢复包");
    recover["description"] = json!(
        "需要管理会话、clients.key 与 rotation.manage 权限，并提交本次操作的密码或动态码。仅为当前账号所属、仍允许接入且活动证书已过期的设备签发。设备用恢复证书完成双向认证后启用下一代证书。"
    );
    recover["responses"]["404"]["description"] = json!("设备不存在或不属于当前账号");
    recover["responses"]["409"]["description"] =
        json!("设备证书未过期、设备无法接入或证书代次已更新");
    if let Some(responses) = recover["responses"].as_object_mut() {
        responses.remove("428");
    }
    paths["/clients/{id}/certificate"]["post"] = download;
    paths["/clients/{id}/certificate/recover"]["post"] = recover;
    paths["/clients/{id}/frp-certificate"]["post"] = frp_certificate(&device);
    paths["/clients/{id}/access"] = json!({
        "get":Access::Read.operation("deviceAccess", "读取设备接入状态及授权版本", std::slice::from_ref(&device), None, reference("DeviceAccess")),
        "patch":Access::SessionWrite.operation("setDeviceAccess", "暂停或恢复设备接入", &[device], Some(verification(object(
            &["expected_revision","enabled"], json!({"expected_revision":reference("Decimal"),"enabled":{"type":"boolean"}})
        ), "password")), reference("DeviceAccess"))
    });
    let schemas = &mut document["components"]["schemas"];
    mqtt_schemas(schemas);
    schemas["ClientKey"] = object(
        &["client_key"],
        json!({"client_key":{"type":"string","readOnly":true,"description":"客户端登记密钥为 64 个小写十六进制字符，替换或撤销前持续有效"}}),
    );
    schemas["DeviceAccess"] = object(
        &["enabled", "revision", "revoked"],
        json!({
            "enabled":{"type":"boolean"},"revision":reference("Decimal"),"revoked":{"type":"boolean"}
        }),
    );
}

fn frp_certificate(device: &Value) -> Value {
    let fingerprint = json!({"type":"string","pattern":"^[0-9a-f]{64}$"});
    let expected = json!({"oneOf":[fingerprint,{"type":"null"}]});
    let request = json!({"oneOf":[
        object(&["action"],json!({"action":{"const":"inspect"}})),
        object(&["action"],json!({"action":{"const":"generate"},"expected_fingerprint":expected})),
        object(&["action","certificate_pem","private_key_pem"],json!({
            "action":{"const":"import"},"expected_fingerprint":expected,
            "certificate_pem":{"type":"string"},"private_key_pem":{"type":"string","writeOnly":true}
        })),
        object(&["action","expected_fingerprint"],json!({"action":{"const":"revoke"},"expected_fingerprint":fingerprint}))
    ]});
    let mut operation = Access::SessionWrite.operation(
        "manageFrpClientCertificate",
        "查看、签发、导入或吊销所属 FRP 实例证书",
        std::slice::from_ref(device),
        Some(request),
        object(&["fingerprint"], json!({"fingerprint":expected})),
    );
    operation["description"] = json!(
        "查询需要 clients.key 权限，签发、导入和吊销还需要 clients.configure 权限。更新已有证书时提交最近查看的指纹，首次签发时留空或提交 null。"
    );
    operation["responses"]["409"] = json!({"description":"证书指纹已变化，请重新查看"});
    operation
}

fn mqtt_schemas(schemas: &mut Value) {
    let identifier = json!({"type":"string","pattern":"^[a-z0-9_-]{1,80}$"});
    let direct = object(
        &["type"],
        json!({"type":{"type":"string","enum":["direct"]}}),
    );
    let mqtt = |mode| {
        json!({
            "type":{"type":"string","enum":["mqtt"]},
            "profile_id":identifier,
            "authentication":mode
        })
    };
    let required = &["type", "profile_id", "authentication"];
    let shared = mqtt(json!({"type":"string","enum":["shared"]}));
    let mut independent = mqtt(json!({"type":"string","enum":["independent"]}));
    independent["credential_ref"] = identifier.clone();
    schemas["ClientAccessInput"] = json!({"oneOf":[
        direct,
        object(required, shared),
        object(&["type","profile_id","authentication","credential_ref"], independent)
    ]});
    schemas["ClientAccess"] = json!({"oneOf":[
        direct,
        object(required, mqtt(json!({"type":"string","enum":["independent","shared"]})))
    ]});
    let security = json!({"type":"string","enum":["plain","tls","pqc"],"default":"pqc",
        "description":"Broker 连接方式为无 TLS、普通 TLS 或 PQC TLS。内层隧道始终使用双向 PQC 认证。"});
    schemas["MqttProfileSummary"] = object(
        &["id", "label", "allow_shared", "security"],
        json!({"id":identifier,"label":{"type":"string"},"allow_shared":{"type":"boolean"},"security":security}),
    );
    let credential = object(
        &["username", "has_password", "has_tls_identity"],
        json!({
            "username":{"type":"string"},"has_password":{"type":"boolean"},"has_tls_identity":{"type":"boolean"}
        }),
    );
    let mut client_credential = credential.clone();
    client_credential["required"] = json!(["ref", "username", "has_password", "has_tls_identity"]);
    client_credential["properties"]["ref"] = identifier.clone();
    let fields = json!({
        "label":{"type":"string"}, "host":{"type":"string"}, "security":security,
        "port":{"type":"integer","minimum":1,"maximum":65535},
        "namespace":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,80}$"},
        "server_name":{"type":"string","description":"Tunnel TLS 服务端证书的名称"},
        "enabled":{"type":"boolean"},"allow_shared":{"type":"boolean"},
        "server":credential,"clients":{"type":"array","items":client_credential}
    });
    let required = [
        "label",
        "host",
        "port",
        "namespace",
        "server_name",
        "enabled",
        "allow_shared",
        "server",
    ];
    let mut relay = fields.clone();
    relay["id"] = identifier;
    relay["source"] = json!({"type":"string","enum":["managed","deployment"]});
    relay["has_ca"] = json!({"type":"boolean","description":"是否已配置自定义 Broker CA"});
    relay["activity"] = json!({
        "oneOf": [reference("MqttRelayActivity"), {"type":"null"}],
        "description":"列表中的当前进程观测，停用返回 null"
    });
    let mut output_required = required.to_vec();
    output_required.extend(["id", "source", "has_ca", "clients", "security"]);
    schemas["MqttRelay"] = object(&output_required, relay);
    mqtt_activity_schema(schemas);
    schemas["MqttRelayPage"] = object(
        &["items", "total", "page", "page_size"],
        json!({
            "items":array("MqttRelay"),"total":{"type":"integer","minimum":0},
            "page":{"type":"integer","minimum":1},"page_size":{"type":"integer","minimum":1,"maximum":100}
        }),
    );
    let mut input = fields;
    input["ca_pem"] = json!({"type":["string","null"],"description":"Broker CA 的 PEM，最大 128 KiB。省略保留，传 null 清除。PQC TLS 启用时需要 ML-DSA-87 根，普通 TLS 未指定时使用公共根，无 TLS 不使用证书。"});
    let password = json!({"type":"string","format":"password","writeOnly":true});
    let identity = json!({
        "oneOf":[object(&["cert_pem", "key_pem"], json!({
            "cert_pem":{"type":"string","writeOnly":true,"description":"与连接方式匹配的 Broker 客户端证书链，最大 32 KiB 的 PEM"},
            "key_pem":{"type":"string","writeOnly":true,"description":"匹配的未加密 PKCS #8 私钥，最大 16 KiB 的 PEM"}
        })),{"type":"null"}],
        "description":"省略时保留已有的 Broker 客户端证书，传 null 清除"
    });
    input["server"] = object(
        &["username"],
        json!({"username":{"type":"string"},"password":password,"tls_identity":identity}),
    );
    input["clients"]["items"] = object(
        &["ref", "username"],
        json!({
            "ref":{"type":"string","pattern":"^[a-z0-9_-]{1,80}$"},"username":{"type":"string"},"password":password,
            "tls_identity":identity
        }),
    );
    schemas["MqttRelayInput"] = object(&required, input);
}

fn mqtt_activity_schema(schemas: &mut Value) {
    let count = json!({"type":"integer","minimum":0});
    let timestamp = json!({"type":["integer","null"],"description":"Unix 纪元秒"});
    let failure = object(
        &["stage", "at"],
        json!({
            "stage":{"type":"string","enum":["broker_connection","bootstrap_subscription",
                "waiting_for_peer","device_tls","device_authorization","session_topics","control_handshake","disconnected"]},
            "at":{"type":"integer","description":"Unix 纪元秒"}
        }),
    );
    schemas["MqttRelayActivity"] = object(
        &[
            "online_devices",
            "waiting_devices",
            "connecting_devices",
            "retrying_devices",
            "observed_at",
            "last_connected_at",
            "last_failure",
        ],
        json!({
            "online_devices":count,"waiting_devices":count,"connecting_devices":count,"retrying_devices":count,
            "observed_at":timestamp,"last_connected_at":timestamp,"last_failure":{"oneOf":[failure,{"type":"null"}]}
        }),
    );
}

fn mqtt_paths(paths: &mut Value, id: &Value) {
    let params = [
        parameter("search", "query", false, json!({"type":"string"})),
        parameter(
            "page",
            "query",
            false,
            json!({"type":"integer","minimum":1,"default":1}),
        ),
        super::page_size_parameter(),
    ];
    paths["/mqtt-relays"] = json!({
        "get":Access::Read.operation("listMqttRelays", "分页查询可见的 MQTT 中继", &params, None, reference("MqttRelayPage")),
        "post":Access::SessionWrite.operation("createMqttRelay", "添加 MQTT 中继", &[], Some(reference("MqttRelayInput")), reference("MqttRelay"))
    });
    paths["/mqtt-relays/{id}"] = json!({
        "put":Access::SessionWrite.operation("updateMqttRelay", "更新 MQTT 中继", std::slice::from_ref(id), Some(reference("MqttRelayInput")), reference("MqttRelay")),
        "delete":Access::SessionWrite.operation("deleteMqttRelay", "删除 MQTT 中继", std::slice::from_ref(id), None, reference("Ok"))
    });
    for (path, method) in [
        ("/mqtt-relays", "post"),
        ("/mqtt-relays/{id}", "put"),
        ("/mqtt-relays/{id}", "delete"),
    ] {
        paths[path][method]["description"] = json!("需要管理员登录会话和资源配置权限。");
    }
}
