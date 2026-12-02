//! 匹配管理 API 路由模板，方法与资源范围由各处理器继续校验。

use axum::http::Method;

pub(super) const STATUS: &[&str] = &[
    "page.overview",
    "page.mappings",
    "page.diagnostics",
    "page.ports",
];
pub(super) const DEVICES: &[&str] = &[
    "page.overview",
    "page.devices",
    "page.mappings",
    "page.public",
    "page.visitors",
    "page.rotation",
    "page.diagnostics",
    "page.traffic",
    "page.configurationHistory",
    "page.notifications",
];
pub(super) const MAPPINGS: &[&str] = &[
    "page.overview",
    "page.mappings",
    "page.public",
    "page.visitors",
    "page.security",
    "page.diagnostics",
    "page.traffic",
    "page.configurationHistory",
    "page.notifications",
];

pub(super) enum Required {
    Baseline,
    Any(&'static [&'static str]),
    All(&'static [&'static str]),
    Snapshot,
    ProjectOwner,
    Unknown,
}

pub(super) fn required(template: &str, method: &Method) -> Required {
    use Required::{All, Any, Baseline, ProjectOwner, Snapshot, Unknown};
    let read = matches!(*method, Method::GET | Method::HEAD);
    let prefix = template.strip_prefix("/api/v1/").unwrap_or(template);
    match prefix {
        "login"
        | "logout"
        | "login-captcha"
        | "credential-challenges"
        | "me"
        | "password"
        | "openapi.json"
        | "permissions"
        | "role-permissions"
        | "role-permissions/{role}" => Baseline,
        "status" => Any(STATUS),
        "events" => Snapshot,
        "projects" if read => Baseline,
        "projects" => Any(&["projects.create"]),
        "projects/{project}/members"
        | "projects/{project}/services"
        | "projects/{project}/services/{service}" => ProjectOwner,
        "accounts" | "accounts/{username}" => match read {
            true => Any(&["page.accounts"]),
            false => Any(&["accounts.manage"]),
        },
        "devices" if read => Any(DEVICES),
        "devices" => Any(&["devices.create"]),
        "devices/{id}/key" if *method == Method::POST => Any(&["devices.key"]),
        "devices/{id}" if *method == Method::DELETE => Any(&["devices.delete"]),
        "devices/{id}/access" | "devices/{id}/bandwidth" | "devices/{id}/runtime-extensions" => {
            match read {
                true => Any(&["page.devices"]),
                false => Any(&["devices.configure"]),
            }
        }
        "devices/{device}/logs"
        | "devices/{device}/logs.jsonl"
        | "devices/{device}/logs/events" => Any(&["devices.logs"]),
        "mappings" if read => Any(MAPPINGS),
        "mappings" => Any(&["mappings.create"]),
        "mappings/{*path}" if *method == Method::DELETE => Any(&["mappings.delete"]),
        "mappings/{*path}" | "mapping-changes" => Any(&["mappings.edit"]),
        "mapping-actions/delete-preview/{*path}" => Any(&["mappings.delete"]),
        "mapping-actions/batch" => All(&["mappings.batch", "mappings.edit"]),
        "mapping-plan/preview" | "mapping-plan/apply" => Any(&["mappings.batch"]),
        "mapping-changes/{id}" | "mapping-versions/{*path}" => {
            Any(&["page.mappings", "page.configurationHistory"])
        }
        "mapping-rollbacks/{*path}" => Any(&["mappings.rollback"]),
        "private-access/grants" if read => Any(&["page.mappings", "page.visitors"]),
        "private-access/grants" | "private-access/grants/revoke" | "private-access/rotate" => {
            Any(&["mappings.configure", "visitors.manage"])
        }
        "mapping-bandwidth/{*path}"
        | "mapping-quotas/{*path}"
        | "native-route-backends/{*path}"
            if read =>
        {
            Any(&["page.mappings"])
        }
        "mapping-bandwidth/{*path}"
        | "mapping-quotas/{*path}"
        | "native-route-backends/{*path}" => Any(&["mappings.configure"]),
        "visitors" if read => Any(&["page.visitors"]),
        "visitors" => Any(&["visitors.manage"]),
        "proxy-diagnostics" => Any(&["page.diagnostics"]),
        "proxy-diagnostics/link" if read => Any(&["page.diagnostics"]),
        "proxy-diagnostics/link" => Any(&["diagnostics.run"]),
        "protocol-catalog" => Any(&["page.protocols"]),
        "protocol-catalog/{id}/label" => Any(&["protocols.manage"]),
        "public-domains" | "public-domains/{host}" | "public-routes" | "public-routes/{id}"
            if read =>
        {
            Any(&["page.public"])
        }
        "public-domains" | "public-domains/{host}" | "public-routes" | "public-routes/{id}" => {
            Any(&["public.manage"])
        }
        "public-routes/{id}/security-group" => Any(&["public.manage"]),
        "port-resources/available" => Any(&["page.ports", "mappings.create", "mappings.edit"]),
        "port-resources"
        | "port-resources/required"
        | "port-resources/groups"
        | "port-resources/groups/{id}"
        | "port-resources/entries" => match read {
            true => Any(&["page.ports"]),
            false => Any(&["ports.manage"]),
        },
        "security-groups" if read => Any(&["page.security", "page.public", "page.mappings"]),
        "security-groups/{id}/preview" | "security-groups/{id}/impact" => Any(&["page.security"]),
        "security-groups"
        | "security-groups/{id}"
        | "security-groups/{id}/disable"
        | "security-groups/{id}/replace"
        | "security-bindings/{*path}" => Any(&["security.manage"]),
        "alerts"
        | "notification-channels/{id}"
        | "alert-rules/{id}"
        | "notification-channels"
        | "alert-rules"
        | "notification-deliveries"
            if read =>
        {
            Any(&["page.notifications"])
        }
        "notification-channels"
        | "notification-channels/{id}"
        | "notification-channels/{id}/test"
        | "alert-rules"
        | "alert-rules/{id}"
        | "alert-rules/preview"
        | "notification-deliveries/{id}/retry" => Any(&["notifications.manage"]),
        "history/traffic" => Any(&["page.traffic"]),
        "history/traffic.csv"
        | "history/traffic/exports"
        | "history/traffic/exports/{id}"
        | "history/traffic/exports/{id}/download" => Any(&["traffic.export"]),
        "history/audit" => Any(&["page.audit"]),
        "history/configuration" => Any(&["page.configurationHistory"]),
        "jobs" | "jobs/runs" => Any(&["page.jobs"]),
        "jobs/preview" | "jobs/{id}" | "jobs/{id}/run" => Any(&["jobs.manage"]),
        "devices/{id}/rotation"
        | "rotation-capabilities"
        | "gateway-rotation/{id}"
        | "rotation-operations/{id}" => Any(&["page.rotation"]),
        "gateway-rotation" | "material-rotation" | "public-certificate" if read => {
            Any(&["page.rotation"])
        }
        "gateway-rotation"
        | "gateway-rotation/policy"
        | "gateway-rotation/{id}/actions"
        | "material-rotation"
        | "material-rotation/{id}/actions"
        | "public-certificate"
        | "devices/{id}/rotate"
        | "devices/{id}/rotation-policy"
        | "devices/{id}/revoke"
        | "devices/{id}/rotation/{operation}/actions"
        | "rotation-operations"
        | "rotation-operations/{id}/actions"
        | "rotation-policies/{resource}" => Any(&["rotation.manage"]),
        "ssh-gateway-identities" | "ssh-gateway-identities/{owner}" if read => {
            Any(&["page.accounts"])
        }
        "ssh-gateway-identities/{owner}" => Any(&["accounts.manage"]),
        path if path.starts_with("login-security/") && read => Any(&["page.securityManagement"]),
        path if path.starts_with("login-security/") => Any(&["securityManagement.manage"]),
        _ => Unknown,
    }
}
