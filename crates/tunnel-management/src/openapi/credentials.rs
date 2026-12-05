//! 管理口令密文及一次性加密挑战的接口描述。

use super::{object, operation, reference, uuid_schema};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value, write: &Value) {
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
        "挑战保留 60 秒且仅可使用一次，绑定目标相对 URL、来源 IP、当前会话和项目空间。登录可在会话建立前申请，其他路径需有效会话。"
    );
    challenge["responses"]["444"] = json!({"description":"登录来源 IP 已封禁，响应体为空"});
    paths["/credential-challenges"]["post"] = challenge;
    for (path, method) in [
        ("/login", "post"),
        ("/password", "post"),
        ("/accounts", "post"),
        ("/accounts/{username}", "patch"),
        ("/clients/{id}/access", "patch"),
        ("/clients/{id}/certificate", "post"),
        ("/clients/{id}/revoke", "post"),
        ("/notification-channels", "post"),
        ("/notification-channels/{id}", "put"),
        ("/mqtt-relays", "post"),
        ("/mqtt-relays/{id}", "put"),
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
                "description":"当前会话已在近 5 分钟内验证密码时，提交空对象直接下载。"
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
