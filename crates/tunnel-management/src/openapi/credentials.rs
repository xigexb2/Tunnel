//! 管理口令密文及一次性加密挑战的接口描述。

use super::{Access, object, operation, reference, uuid_schema};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value, write: &Value) {
    two_factor(document);
    let binary =
        || json!({"type":"string","pattern":"^[A-Za-z0-9_-]+$","description":"无填充的 Base64URL"});
    document["components"]["schemas"]["CredentialEnvelope"] = object(
        &["challenge_id", "public_key", "nonce", "ciphertext"],
        json!({
            "challenge_id": uuid_schema(),
            "public_key": binary(),
            "nonce": binary(),
            "ciphertext": binary()
        }),
    );
    document["components"]["schemas"]["CredentialChallenge"] = object(
        &["id", "public_key"],
        json!({"id":uuid_schema(), "public_key":binary()}),
    );
    let paths = &mut document["paths"];
    let mut challenge = operation(
        "issueCredentialChallenge",
        "申请一次性密码加密挑战",
        &[write],
        Some(object(
            &["path"],
            json!({"path":{"type":"string","description":"以 / 开头的目标 API 相对 URL，省略 /api/v1，保留请求的查询字符串","example":"/login"}}),
        )),
        reference("CredentialChallenge"),
    );
    challenge["security"] = json!([{"sessionCookie":[]}, {}]);
    challenge["description"] = json!(
        "挑战保留 60 秒且仅可使用一次，绑定目标相对 URL、来源 IP 和当前会话。登录可在会话建立前申请，其他路径需有效会话。"
    );
    challenge["responses"]["444"] = json!({"description":"登录来源 IP 已封禁，响应体为空"});
    paths["/credential-challenges"]["post"] = challenge;
    for (path, method) in [
        ("/login", "post"),
        ("/password", "post"),
        ("/two-factor/setup", "post"),
        ("/two-factor/enable", "post"),
        ("/two-factor", "delete"),
        ("/accounts", "post"),
        ("/accounts/{username}", "patch"),
        ("/accounts/{username}", "delete"),
        ("/clients/{id}/access", "patch"),
        ("/clients/{id}/key", "put"),
        ("/clients/{id}/certificate", "post"),
        ("/public-domain-certificates/private-key", "post"),
        ("/public-certificates/{id}/download", "post"),
        ("/clients/{id}/frp-certificate", "post"),
        ("/clients/{id}/deployment", "post"),
        ("/clients/{id}/certificate/recover", "post"),
        ("/clients/{id}/revoke", "post"),
        ("/notification-channels", "post"),
        ("/notification-channels/{id}", "put"),
        ("/mqtt-relays", "post"),
        ("/mqtt-relays/{id}", "put"),
        ("/settings/compat-clients/frp", "put"),
        ("/settings/compat-clients/neutrino", "put"),
        ("/settings/compat-clients/neutrino/truststore", "post"),
        ("/system/backup/settings", "post"),
        ("/system/backup/test", "post"),
        ("/system/backup/records/{id}/restore", "post"),
    ] {
        let operation = &mut paths[path][method];
        let request = &mut operation["requestBody"]["content"]["application/json"];
        request["x-encrypted-payload-schema"] = request["schema"].take();
        request["schema"] = reference("CredentialEnvelope");
        if path == "/clients/{id}/certificate" {
            request["schema"] = json!({
                "oneOf":[reference("CredentialEnvelope"),{"type":"object","maxProperties":0}],
                "description":"未启用双重验证且当前会话已在近 5 分钟内验证密码时，可提交空对象直接下载。"
            });
        }
        if path.starts_with("/notification-channels") {
            request["schema"] = json!({
                "oneOf":[reference("CredentialEnvelope"),request["x-encrypted-payload-schema"].clone()],
                "description":"管理台通过一次性挑战提交渠道凭据。自动化可以沿用渠道 JSON 配置。"
            });
        }
        operation["x-credential-encryption"] = json!({
            "curve": "P-256",
            "key_format": "SEC1 uncompressed",
            "key_agreement": "ECDH",
            "key_derivation": "HKDF-SHA256",
            "salt": "UTF-8(challenge_id)",
            "info": "xigexb-console-credentials-v1",
            "cipher": "AES-256-GCM",
            "nonce_bytes": 12,
            "tag_bytes": 16,
            "aad": "UTF-8(challenge path)"
        });
    }
}

/// 统一描述敏感请求的密码与动态码两种证明方式
pub(super) fn verification(mut schema: Value, password_field: &str) -> Value {
    schema["properties"][password_field] =
        json!({"type":"string","format":"password","writeOnly":true});
    schema["properties"]["code"] = totp_code();
    schema["oneOf"] = json!([{"required":[password_field]}, {"required":["code"]}]);
    schema["description"] = json!("已启用双重验证的账号提交动态码，其他账号提交当前密码。");
    schema
}

pub(super) fn totp_code() -> Value {
    json!({"type":"string","pattern":"^[0-9]{6}$","writeOnly":true,"description":"验证器生成的 6 位动态码"})
}

fn two_factor(document: &mut Value) {
    let schema = &mut document["components"]["schemas"];
    schema["TwoFactorStatus"] = object(
        &["enabled", "remaining_recovery_codes"],
        json!({
            "enabled":{"type":"boolean"},
            "remaining_recovery_codes":{"type":"integer","minimum":0}
        }),
    );
    schema["TwoFactorSetup"] = object(
        &["secret", "uri", "setup_id"],
        json!({
            "secret":{"type":"string","description":"用于手动添加认证器的 Base32 密钥"},
            "uri":{"type":"string","description":"仅向当前绑定流程提供的认证器 URI"},
            "setup_id":uuid_schema()
        }),
    );
    schema["TwoFactorEnabled"] = object(
        &["enabled", "recovery_codes"],
        json!({
            "enabled":{"const":true},
            "recovery_codes":{"type":"array","minItems":10,"maxItems":10,"items":{"type":"string"},
                "description":"初始化成功时返回的一次性恢复码"}
        }),
    );
    let paths = &mut document["paths"];
    paths["/two-factor"] = json!({
        "get":Access::Read.operation("twoFactorStatus", "读取当前账号双重验证状态", &[], None, reference("TwoFactorStatus")),
        "delete":Access::AccountWrite.operation("disableTwoFactor", "用动态码停用双重验证", &[],
            Some(object(&["code"], json!({"code":totp_code()}))),
            object(&["enabled"], json!({"enabled":{"const":false}})))
    });
    paths["/two-factor/setup"]["post"] = Access::AccountWrite.operation(
        "setupTwoFactor",
        "确认当前密码并开始绑定验证器",
        &[],
        Some(object(
            &["password"],
            json!({"password":{"type":"string","format":"password","writeOnly":true}}),
        )),
        reference("TwoFactorSetup"),
    );
    paths["/two-factor/enable"]["post"] = Access::AccountWrite.operation(
        "enableTwoFactor",
        "验证动态码并启用双重验证",
        &[],
        Some(object(
            &["setup_id", "code"],
            json!({"setup_id":uuid_schema(),"code":totp_code()}),
        )),
        reference("TwoFactorEnabled"),
    );
    paths["/two-factor"]["get"]["security"] = json!([{"sessionCookie":[]}]);
}
