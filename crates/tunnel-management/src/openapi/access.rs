//! 项目、账号和设备授权接口的管理契约。

use super::{Access, array, nullable, object, parameter, path_uuid, reference, uuid_schema};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let project = path_uuid("project");
    let service = path_uuid("service");
    let device = path_uuid("id");
    let username = parameter(
        "username",
        "path",
        true,
        json!({"type":"string","pattern":"^[a-z0-9_-]{3,40}$"}),
    );
    let password = json!({"type":"string","format":"password","writeOnly":true});
    let name = object(&["name"], json!({"name":{"type":"string"}}));
    let roles = json!({"type":"string","enum":["editor","viewer"]});
    let paths = &mut document["paths"];
    let mut mqtt_profiles = Access::Read.operation(
        "listMqttProfiles",
        "列出可用于添加客户端的 MQTT 接入配置",
        &[],
        None,
        array("MqttProfileSummary"),
    );
    mqtt_profiles["description"] = json!(
        "需要当前空间的配置权限，以及新增设备、创建或编辑映射、管理公网路由中的任一操作权限。仅返回已启用的中继。"
    );
    paths["/mqtt-profiles"]["get"] = mqtt_profiles;
    mqtt_paths(paths, &device);
    paths["/accounts"] = json!({
        "get":Access::AdminRead.operation("listAccounts", "列出平台用户账号", &[], None, array("Account")),
        "post":Access::AdminWrite.operation("createAccount", "创建平台账号并要求首次登录改密", &[], Some(object(
            &["username","role","password"],json!({
                "username":{"type":"string","pattern":"^[a-z0-9_-]{3,40}$"},
                "role":{"type":"string","enum":["maintainer","operator","viewer"]},"password":password
            })
        )),reference("Account"))
    });
    paths["/password"] = json!({"post":Access::AccountWrite.operation("changePassword", "修改当前登录账号密码并使旧会话失效", &[], Some(object(
        &["current","password"],json!({"current":password,"password":password})
    )),reference("Ok"))});
    paths["/password"]["post"]["description"] =
        json!("需要登录会话。首次登录待改密的账号也可调用。");
    paths["/projects"] = json!({
        "get":Access::AccountRead.operation("listProjects", "列出可访问项目", &[], None, array("Project")),
        "post":Access::AccountWrite.operation("createProject", "创建项目", &[], Some(name), reference("Project"))
    });
    paths["/projects/{project}/members"] = json!({
        "get":Access::OwnerRead.operation("listProjectMembers", "列出项目成员", std::slice::from_ref(&project), None, array("ProjectMember")),
        "put":Access::OwnerWrite.operation("setProjectMember", "授权成员或移除项目访问权限", std::slice::from_ref(&project), Some(object(
            &["username"], json!({"username":{"type":"string"},"role":{"enum":["editor","viewer",null],"description":"null 或省略时移除成员"}})
        )), reference("Ok"))
    });
    paths["/projects/{project}/services"] = json!({
        "get":Access::OwnerRead.operation("listProjectServices", "列出项目服务账号", std::slice::from_ref(&project), None, array("ProjectService")),
        "post":Access::OwnerWrite.operation("createProjectService", "创建项目服务账号并返回一次性可见的凭据", std::slice::from_ref(&project), Some(object(
            &["name","role"], json!({"name":{"type":"string"},"role":roles})
        )), object(&["service","token"], json!({"service":reference("ProjectService"),"token":{"type":"string","readOnly":true}})))
    });
    paths["/projects/{project}/services/{service}"] = json!({
        "delete":Access::OwnerWrite.operation("revokeProjectService", "撤销项目服务凭据", &[project, service], None, reference("Ok"))
    });
    paths["/accounts/{username}"] = json!({
        "patch":Access::AdminWrite.operation("setAccountAccess", "按版本调整账号授权或重置密码", &[username], Some(object(
            &["expected_revision","password"], json!({"expected_revision":reference("Decimal"),"password":password,
                "enabled":nullable("boolean"),"role":{"enum":["maintainer","operator","viewer",null]},
                "reset_password":{"type":["string","null"],"format":"password","writeOnly":true}})
        )), reference("Account"))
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
    paths["/clients/{id}"] = json!({"delete":deletion});
    let mut reveal = Access::ProjectSessionWrite.operation(
        "revealClientKey",
        "查看完整设备 key",
        std::slice::from_ref(&device),
        None,
        reference("ClientKey"),
    );
    reveal["description"] =
        json!("需要管理会话和 clients.key 权限。仅查询当前空间内的设备，成功读取时记录审计。");
    reveal["responses"]["200"]["headers"]["Cache-Control"] =
        json!({"schema":{"type":"string","const":"no-store"}});
    paths["/clients/{id}/key"]["post"] = reveal;
    let mut download = Access::ProjectSessionWrite.operation(
        "downloadClientCertificate",
        "下载客户端证书",
        std::slice::from_ref(&device),
        Some(object(&["password"], json!({"password": password}))),
        json!({"type":"string","format":"binary"}),
    );
    download["description"] = json!(
        "需要管理会话和 clients.key 权限。当前会话首次下载需要验证密码，验证后 5 分钟内可直接下载。ZIP 内含 client.pem、client.key 和 tunnel-ca.pem。成功下载时记录审计。"
    );
    download["responses"]["200"]["content"] =
        json!({"application/zip":{"schema":{"type":"string","format":"binary"}}});
    download["responses"]["200"]["headers"] = json!({
        "Cache-Control":{"schema":{"type":"string","const":"no-store"}},
        "Content-Disposition":{"schema":{"type":"string"}}
    });
    download["responses"]["404"] = json!({"description":"当前空间内没有该客户端的可下载证书", "content":{"application/json":{"schema":reference("Error")}}});
    download["responses"]["428"] = json!({"description":"需要验证当前账号密码", "content":{"application/json":{"schema":reference("Error")}}});
    paths["/clients/{id}/certificate"]["post"] = download;
    paths["/clients/{id}/access"] = json!({
        "get":Access::Read.operation("deviceAccess", "读取设备接入状态及授权版本", std::slice::from_ref(&device), None, reference("DeviceAccess")),
        "patch":Access::ProjectSessionWrite.operation("setDeviceAccess", "暂停或恢复设备接入", &[device], Some(object(
            &["expected_revision","password","enabled"], json!({"expected_revision":reference("Decimal"),"password":password,"enabled":{"type":"boolean"}})
        )), reference("DeviceAccess"))
    });
    let schemas = &mut document["components"]["schemas"];
    mqtt_schemas(schemas);
    schemas["ClientKey"] = object(
        &["client_key"],
        json!({"client_key":{"type":"string","readOnly":true,"description":"新签发客户端 key 为 64 个小写十六进制字符，已签发的客户端 key 长期有效"}}),
    );
    schemas["Project"] = object(
        &["id", "owner", "name", "role"],
        json!({
            "id":uuid_schema(),"owner":{"type":"string"},"name":{"type":"string"},
            "role":{"type":"string","enum":["owner","editor","viewer"]}
        }),
    );
    schemas["ProjectMember"] = object(
        &["username", "role"],
        json!({
            "username":{"type":"string"},"role":{"type":"string","enum":["owner","editor","viewer"]}
        }),
    );
    schemas["ProjectService"] = object(
        &["id", "name", "role", "created_at", "revoked"],
        json!({
            "id":uuid_schema(),"name":{"type":"string"},"role":{"type":"string","enum":["editor","viewer"]},
            "created_at":{"type":"integer","format":"int64"},"revoked":{"type":"integer","enum":[0,1]}
        }),
    );
    schemas["DeviceAccess"] = object(
        &["enabled", "revision", "revoked"],
        json!({
            "enabled":{"type":"boolean"},"revision":reference("Decimal"),"revoked":{"type":"boolean"}
        }),
    );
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
    schemas["MqttProfileSummary"] = object(
        &["id", "label", "allow_shared"],
        json!({"id":identifier,"label":{"type":"string"},"allow_shared":{"type":"boolean"}}),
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
        "label":{"type":"string"}, "host":{"type":"string"},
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
    relay["has_ca"] =
        json!({"type":"boolean","description":"是否已配置可用的 ML-DSA-65 Broker CA"});
    let mut output_required = required.to_vec();
    output_required.extend(["id", "source", "has_ca", "clients"]);
    schemas["MqttRelay"] = object(&output_required, relay);
    schemas["MqttRelayPage"] = object(
        &["items", "total", "page", "page_size"],
        json!({
            "items":array("MqttRelay"),"total":{"type":"integer","minimum":0},
            "page":{"type":"integer","minimum":1},"page_size":{"type":"integer","minimum":1,"maximum":100}
        }),
    );
    let mut input = fields;
    input["ca_pem"] = json!({"type":["string","null"],"description":"ML-DSA-65 Broker CA 的 PEM，最大 128 KiB。省略以保留原配置，传 null 清除。启用中继时必须已有可用 CA 或提供新 CA。"});
    let password = json!({"type":"string","format":"password","writeOnly":true});
    let identity = json!({
        "oneOf":[object(&["cert_pem", "key_pem"], json!({
            "cert_pem":{"type":"string","writeOnly":true,"description":"ML-DSA-65 Broker 客户端证书链，最大 32 KiB 的 PEM"},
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

fn mqtt_paths(paths: &mut Value, id: &Value) {
    let params = [
        parameter("search", "query", false, json!({"type":"string"})),
        parameter(
            "page",
            "query",
            false,
            json!({"type":"integer","minimum":1,"default":1}),
        ),
        parameter(
            "page_size",
            "query",
            false,
            json!({"type":"integer","minimum":1,"maximum":100,"default":20}),
        ),
    ];
    paths["/mqtt-relays"] = json!({
        "get":Access::Read.operation("listMqttRelays", "分页查询当前空间的 MQTT 中继", &params, None, reference("MqttRelayPage")),
        "post":Access::ProjectSessionWrite.operation("createMqttRelay", "添加 MQTT 中继", &[], Some(reference("MqttRelayInput")), reference("MqttRelay"))
    });
    paths["/mqtt-relays/{id}"] = json!({
        "put":Access::ProjectSessionWrite.operation("updateMqttRelay", "更新 MQTT 中继", std::slice::from_ref(id), Some(reference("MqttRelayInput")), reference("MqttRelay")),
        "delete":Access::ProjectSessionWrite.operation("deleteMqttRelay", "删除 MQTT 中继", std::slice::from_ref(id), None, reference("Ok"))
    });
    for (path, method) in [
        ("/mqtt-relays", "post"),
        ("/mqtt-relays/{id}", "put"),
        ("/mqtt-relays/{id}", "delete"),
    ] {
        paths[path][method]["description"] = json!("需要管理员登录会话和当前空间的配置权限。");
    }
}
