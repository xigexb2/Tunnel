//! 设备证书、网关证书与托管材料轮换契约。

use super::{Access, array, nullable, object, path_uuid, reference, success, uuid_schema};
use serde_json::{Value, json};

mod operations;
mod public_certificate;

pub(super) fn register(document: &mut Value) {
    operations::register(document);
    public_certificate::register(document);
    let id = path_uuid("id");
    let int = json!({"type":"integer","format":"int64"});
    let password = json!({"type":"string","format":"password","writeOnly":true});
    let verification_code = json!({"type":"string","pattern":"^[0-9]{6}$","writeOnly":true});
    let idempotency = json!({"type":"string","pattern":"^[A-Za-z0-9_-]{8,80}$"});
    let generation = json!({"type":"string","minLength":43,"maxLength":43});
    let actions = json!({"type":"string","enum":["cancel","retry"]});
    let paths = &mut document["paths"];
    paths["/clients/{id}/rotation"] = json!({"get":Access::Read.operation("deviceRotation", "读取设备证书和轮换状态", std::slice::from_ref(&id), None, reference("DeviceRotation"))});
    let mut start = Access::Write.operation(
        "startDeviceRotation",
        "提交设备身份轮换",
        std::slice::from_ref(&id),
        Some(object(
            &[],
            json!({
                "expected_generation":int,"idempotency_key":uuid_schema()
            }),
        )),
        reference("DeviceRotationResult"),
    );
    start["requestBody"]["required"] = false.into();
    paths["/clients/{id}/rotate"] = json!({"post":start});
    paths["/clients/{id}/rotation-policy"] = json!({"patch":Access::Write.operation("updateDeviceRotationPolicy", "更新设备自动轮换策略", std::slice::from_ref(&id), Some(object(
        &["enabled","renew_before_seconds","expected_version"], json!({"enabled":{"type":"boolean"},"renew_before_seconds":int,"expected_version":int})
    )), reference("DeviceRotationPolicy"))});
    paths["/clients/{id}/revoke"] = json!({"post":Access::ProjectSessionWrite.operation("revokeDeviceIdentity", "使用当前账号密码紧急吊销客户端证书", std::slice::from_ref(&id), Some(object(
        &["password"], json!({"password":password})
    )), reference("DeviceRevocation"))});
    paths["/clients/{id}/rotation/{operation}/actions"] = json!({"post":Access::Write.operation("deviceRotationAction", "取消或重试设备轮换", &[id.clone(),path_uuid("operation")], Some(object(
        &["action"],json!({"action":actions})
    )), reference("DeviceRotationResult"))});
    paths["/rotation-capabilities"] = json!({"get":Access::MaintenanceRead.operation("rotationCapabilities", "读取部署的独立认证和当前账号的各资源授权", &[], None, reference("RotationCapabilities"))});
    paths["/gateway-rotation"] = json!({
        "get":Access::MaintenanceRead.operation("gatewayRotation", "读取网关活动证书、轮换能力和运维状态", &[], None, reference("GatewayRotation")),
        "post":success(protected("startGatewayRotation", "按活动证书代次提交续期或换钥", &[], object(
            &["expected_generation","idempotency_key","action","password","verification_code"],json!({
                "expected_generation":generation,"idempotency_key":idempotency,"action":{"type":"string","enum":["renew","rekey"]},"password":password,"verification_code":verification_code
            })
        ), reference("OperationId")), "202", "轮换操作已入队")
    });
    paths["/gateway-rotation/policy"] = json!({"patch":protected("updateGatewayRotationPolicy", "按版本更新网关证书轮换策略", &[], object(
        &["enabled","interval_secs","version","password","verification_code"],json!({
            "enabled":{"type":"boolean"},"interval_secs":{"type":"integer","minimum":3600,"maximum":43200},"version":int,"password":password,"verification_code":verification_code
        })
    ), reference("GatewayRotationPolicy"))});
    paths["/gateway-rotation/{id}"] = json!({"get":Access::MaintenanceRead.operation("gatewayRotationOperation", "查询网关证书轮换操作", std::slice::from_ref(&id), None, reference("GatewayRotationOperation"))});
    paths["/gateway-rotation/{id}/actions"] = json!({"post":protected("gatewayRotationAction", "取消或重试网关证书轮换，重试须提供幂等键", std::slice::from_ref(&id), object(
        &["action","password","verification_code"],json!({"action":actions,"password":password,"verification_code":verification_code,"idempotency_key":idempotency})
    ), reference("OperationId"))});
    paths["/material-rotation"] = json!({
        "get":Access::MaintenanceRead.operation("materialRotation", "读取密钥环、CA 信任和轮换进度", &[], None, reference("MaterialRotation")),
        "post":success(protected("startMaterialRotation", "提交密钥环、CA 信任或通信口令轮换", &[], reference("MaterialRotationInput"), reference("OperationId")), "202", "轮换操作已入队")
    });
    let mut action = protected(
        "materialRotationAction",
        "取消或重试材料轮换，重试须提供幂等键",
        &[id],
        object(
            &["action", "password", "verification_code"],
            json!({"action":actions,"password":password,"verification_code":verification_code,"idempotency_key":idempotency,"confirmed":{"type":"boolean","default":false}}),
        ),
        reference("OperationId"),
    );
    action["responses"]["202"] = json!({"description":"重试已入队","content":{"application/json":{"schema":reference("OperationId")}}});
    paths["/material-rotation/{id}/actions"] = json!({"post":action});
    let schemas = &mut document["components"]["schemas"];
    schemas["RotationCapabilities"] = object(
        &["second_factor", "resources"],
        json!({"second_factor":{"type":"string","enum":["totp"]},"resources":array("RotationCapability")}),
    );
    schemas["RotationCapability"] = object(
        &["resource", "configured", "authorized", "reason"],
        json!({
            "resource":{"type":"string","enum":["gateway_leaf","gateway_policy","pki_trust","wrapping_key","transport_token"]},
            "configured":{"type":"boolean"},"authorized":{"type":"boolean"},"reason":nullable("string")
        }),
    );
    schemas["DeviceRotationPolicy"] = object(
        &[
            "enabled",
            "renew_before_seconds",
            "version",
            "interval_seconds",
        ],
        json!({
            "enabled":{"type":"boolean"},"renew_before_seconds":int,"version":int,
            "interval_seconds":nullable("integer")
        }),
    );
    schemas["DeviceRotation"] = object(
        &[
            "generation",
            "fingerprint",
            "expires_at",
            "next_at",
            "policy",
            "operations",
            "revocation",
        ],
        json!({
            "generation":int,"fingerprint":nullable("string"),"expires_at":nullable("integer"),"next_at":nullable("integer"),"policy":reference("DeviceRotationPolicy"),
            "operations":array("DeviceRotationOperation"),"revocation":{"anyOf":[reference("DeviceRevocation"),{"type":"null"}]}
        }),
    );
    schemas["DeviceRotationResult"] = object(
        &["pending", "operation"],
        json!({"pending":{"type":"boolean"},"operation":reference("DeviceRotationOperation")}),
    );
    schemas["DeviceRevocation"] = object(
        &["actor", "revoked_at", "generation", "fingerprint"],
        json!({
            "actor":{"type":"string"},"revoked_at":int,"generation":int,"fingerprint":nullable("string")
        }),
    );
    schemas["DeviceRotationOperation"] = json!({"allOf":[reference("RotationOperation"),object(
        &["source","expected_generation","target_generation","created_at","deadline"],json!({
            "source":{"type":"string","enum":["manual","automatic","device_key"]},"expected_generation":int,"target_generation":int,"created_at":int,"deadline":int,
            "old_fingerprint":{"type":"string"},"candidate_fingerprint":nullable("string"),"drain_until":nullable("integer")
        })
    )]});
    schemas["GatewayRotationPolicy"] = object(
        &["enabled", "interval_secs", "version", "next_at"],
        json!({
            "enabled":{"type":"boolean"},"interval_secs":int,"version":int,"next_at":nullable("integer")
        }),
    );
    schemas["GatewayRotationOperation"] = json!({"allOf":[reference("RotationOperation"),object(
        &["expected_generation","generation","trigger","actor","action","requested_at"],json!({
            "expected_generation":generation,"generation":nullable("string"),"trigger":{"type":"string"},
            "actor":{"type":"string"},"action":{"type":"string","enum":["renew","rekey"]},"requested_at":int
        })
    )]});
    schemas["GatewayRotation"] = object(
        &[
            "active",
            "policy",
            "operations",
            "transport_token",
            "capabilities",
        ],
        json!({
            "active":object(&["generation","host","not_before","expires_at"],json!({"generation":generation,"host":{"type":"string"},"not_before":int,"expires_at":int})),
            "policy":reference("GatewayRotationPolicy"),"operations":array("GatewayRotationOperation"),
            "transport_token":{"type":"object"},"capabilities":{"type":"array","items":object(&["resource","mode","reason"],json!({
                "resource":{"type":"string"},"mode":{"type":"string"},"reason":{"type":"string"}
            }))}
        }),
    );
    schemas["RotationOperation"] = object(
        &[
            "id",
            "status",
            "updated_at",
            "error",
            "can_cancel",
            "can_retry",
        ],
        json!({
            "id":uuid_schema(),"status":{"type":"string"},"updated_at":int,"error":nullable("string"),
            "can_cancel":{"type":"boolean"},"can_retry":{"type":"boolean"}
        }),
    );
    schemas["MaterialRotationInput"] = object(
        &[
            "resource",
            "action",
            "expected_generation",
            "idempotency_key",
            "confirmed",
            "password",
            "verification_code",
        ],
        json!({
            "resource":{"type":"string","enum":["wrapping_key","pki_trust","transport_token"]},
            "action":{"type":"string","enum":["rewrap","verify","publish","generate","trust","activate","retire","rotate"]},
            "expected_generation":{"type":"string","minLength":1,"maxLength":64},"idempotency_key":idempotency,
            "confirmed":{"type":"boolean","description":"启用或撤下 CA 信任和变更通信口令时必须明确确认"},"password":password,"verification_code":verification_code
        }),
    );
    schemas["MaterialRotation"] = object(
        &["wrapping", "trust", "managed", "operations"],
        json!({
            "wrapping":{"type":["object","null"]},
            "trust":{"anyOf":[object(
                &["generation","active","successor_configured","successor_source","signer_rejected","automatic_activation_at","automatic_reopen","automatic_schedule_error"],
                json!({
                    "generation":generation,"active":{"type":"object"},
                    "successor_configured":{"type":"boolean"},
                    "successor_source":{"enum":["prepared","authorized_signer",null]},
                    "signer_rejected":{"type":"boolean"},"automatic_activation_at":nullable("integer"),
                    "automatic_reopen":{"type":"boolean"},"automatic_schedule_error":nullable("string")
                })
            ),{"type":"null"}]},"managed":{"type":"boolean"},
            "operations":{"type":"array","items":object(&["id","resource","action","status"],json!({
                "id":uuid_schema(),"resource":{"type":"string"},"action":{"type":"string"},"status":{"type":"string"}
            }))}
        }),
    );
}

fn protected(id: &str, title: &str, params: &[Value], body: Value, response: Value) -> Value {
    let mut operation = Access::MaintenanceWrite.operation(id, title, params, Some(body), response);
    operation["description"] = json!(
        "需要系统管理员或运维登录会话、对应资源的独立授权、当前密码及认证器验证码。每个验证码只能使用一次。"
    );
    operation
}
