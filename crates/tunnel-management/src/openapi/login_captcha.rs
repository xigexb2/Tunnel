//! 记录登录验证码的 HTTP 契约。

use super::{error, object, operation};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value, write: &Value) {
    let mut challenge = operation(
        "loginCaptcha",
        "读取登录验证码状态并获取图片",
        &[write],
        Some(object(
            &["username"],
            json!({"username":{"type":"string","minLength":1,"maxLength":96}}),
        )),
        object(
            &["required"],
            json!({
                "required":{"type":"boolean"},
                "challenge_id":{"type":"string","format":"uuid","description":"需要验证码时返回"},
                "image":{"type":"string","description":"需要验证码时返回 PNG 图像的 data URL"}
            }),
        ),
    );
    challenge["description"] = json!(
        "同一来源 IP 和账号连续五次密码错误后生成六位数字图形验证码。图像有效期两分钟，验证后失效。"
    );
    challenge["security"] = json!([]);
    let locked = json!({"description":"客户端 IP 已锁定，无响应正文"});
    challenge["responses"]["444"] = locked.clone();
    document["paths"]["/login-captcha"]["post"] = challenge;
    document["paths"]["/login"]["post"]["responses"]["401"] = error(
        "认证失败时返回 401。代码 captcha_required 表示须获取图形挑战，在加密登录正文提交 captcha.challenge_id 和六位数字 captcha.answer。代码 two_factor_required 表示密码已通过，须同时提交验证器动态码或恢复码；图形挑战如有需要应重新获取。",
    );
    document["paths"]["/login"]["post"]["responses"]["444"] = locked;
}
