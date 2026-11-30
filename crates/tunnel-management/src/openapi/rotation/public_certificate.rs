//! 公网业务证书状态与手动重载的 HTTP 契约。

use super::super::{Access, error, nullable, object, reference};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let input = object(
        &["expected_generation", "password", "verification_code"],
        json!({
            "expected_generation": {"type":["string","null"],"pattern":"^[A-Za-z0-9_-]{43}$"},
            "password":{"type":"string","format":"password","writeOnly":true},
            "verification_code":{"type":"string","pattern":"^[0-9]{6}$","writeOnly":true}
        }),
    );
    let mut reload = Access::MaintenanceWrite.operation(
        "reloadPublicCertificate",
        "重载部署已配置的公网证书",
        &[],
        Some(input),
        reference("PublicCertificateStatus"),
    );
    reload["responses"]["409"] = error("证书代次已变化或正在重载");
    reload["responses"]["422"] = error("公网证书候选未通过验证");
    reload["responses"]["503"] = error("公网证书暂不可读");
    document["paths"]["/public-certificate"] = json!({
        "get":Access::MaintenanceRead.operation("publicCertificate", "读取公网证书实际应用代次", &[], None, reference("PublicCertificateStatus")),
        "post":reload,
    });
    let schemas = &mut document["components"]["schemas"];
    schemas["PublicCertificateStatus"] = object(
        &["https_configured", "http3_configured", "certificate"],
        json!({
            "https_configured":{"type":"boolean"}, "http3_configured":{"type":"boolean"},
            "certificate":{"anyOf":[reference("PublicCertificateSnapshot"),{"type":"null"}]}
        }),
    );
    schemas["PublicCertificateSnapshot"] = object(
        &[
            "generation",
            "expires_at",
            "loaded_at",
            "https_generation",
            "http3_generation",
            "last_error",
        ],
        json!({
            "generation":nullable("string"), "expires_at":nullable("integer"), "loaded_at":nullable("integer"),
            "https_generation":nullable("string"), "http3_generation":nullable("string"), "last_error":nullable("string")
        }),
    );
}
