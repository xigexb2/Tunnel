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
    "page.clients",
    "page.mappings",
    "page.public",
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
    Unknown,
}

pub(super) fn required(template: &str, method: &Method) -> Required {
    use Required::{All, Any, Baseline, Snapshot, Unknown};
    let read = matches!(*method, Method::GET | Method::HEAD);
    let prefix = template.strip_prefix("/api/v1/").unwrap_or(template);
    match prefix {
        "login"
        | "logout"
        | "login-captcha"
        | "credential-challenges"
        | "me"
        | "password"
        | "two-factor"
        | "two-factor/setup"
        | "two-factor/enable"
        | "openapi.json"
        | "appearance"
        | "appearance/assets/{asset}"
        | "system/latest-release"
        | "permissions"
        | "role-permissions"
        | "role-permissions/{role}" => Baseline,
        "roles/{role}/accounts" => Any(&["page.roles"]),
        "roles/{role}/accounts/{username}" => Any(&["roles.manage"]),
        // 备份接口的请求提取器统一校验系统管理员。
        "system/backup"
        | "system/backup/settings"
        | "system/backup/test"
        | "system/backup/records"
        | "system/backup/records/{id}"
        | "system/backup/records/{id}/download"
        | "system/backup/records/{id}/restore" => Baseline,
        "settings/compat-clients/frp"
        | "settings/compat-clients/neutrino"
        | "settings/compat-clients/frp/reveal"
        | "settings/compat-clients/neutrino/reveal"
        | "settings/compat-clients/frp/tls-certificate"
        | "settings/compat-clients/neutrino/tls-certificate"
        | "settings/compat-clients/neutrino/truststore" => Any(&["page.compatClients"]),
        "status" => Any(STATUS),
        "target-presets" if read => Any(&["page.targetPresets"]),
        "target-presets" => Any(&["targetPresets.manage"]),
        "monitoring/runtime" if read => Any(&["page.monitoring"]),
        "system-logs" if read => Any(&["monitoring.logs"]),
        "system-logs" | "system-logs/settings" => {
            All(&["monitoring.logs", "monitoring.manageLogs"])
        }
        "events" => Snapshot,
        "accounts" | "accounts/{username}" => match read {
            true => Any(&["page.accounts"]),
            false => Any(&["accounts.manage"]),
        },
        "clients/options" if read => Any(DEVICES),
        "endpoints" | "endpoints/{id}/credentials" if read => Any(&["page.endpoints"]),
        "endpoints" | "endpoints/{id}" | "endpoints/{id}/drain" => Any(&["endpoints.manage"]),
        "endpoints/{id}/key" if matches!(*method, Method::POST | Method::PUT) => {
            Any(&["endpoints.manage"])
        }
        "clients/types" if read => Any(&["clients.create", "page.clients"]),
        "geox" | "geox/update" => Any(&["page.geox"]),
        path if path == "download-proxies" || path.starts_with("download-proxies/") => {
            Any(&["page.downloadProxies"])
        }
        "mqtt-profiles" if read => Any(&[
            "clients.create",
            "mappings.create",
            "mappings.edit",
            "public.manage",
        ]),
        "mqtt-relays" if read => Any(&[
            "page.mqttRelays",
            "mappings.create",
            "mappings.edit",
            "public.manage",
        ]),
        "mqtt-relays" | "mqtt-relays/{id}" => Any(&["mqttRelays.manage"]),
        "clients" if read => Any(&["page.clients"]),
        "clients/{id}/frp-proxies" if read => Any(&["page.clients"]),
        "clients" => Any(&["clients.create"]),
        "clients/{id}/key" if matches!(*method, Method::POST | Method::PUT) => {
            Any(&["clients.key"])
        }
        "clients/{id}/certificate" | "clients/{id}/frp-certificate" if *method == Method::POST => {
            Any(&["clients.key"])
        }
        "clients/{id}/certificate/recover" if *method == Method::POST => {
            All(&["clients.key", "rotation.manage"])
        }
        "clients/{id}/deployment" if *method == Method::POST => Any(&["clients.key"]),
        "clients/{id}/deployment/options" if read => Any(&["clients.key"]),
        "clients/{id}" if *method == Method::DELETE => Any(&["clients.delete"]),
        "clients/{id}" if *method == Method::PATCH => Any(&["clients.configure"]),
        "clients/{id}/neutrino-mappings" if read => Any(&["page.clients"]),
        "clients/{id}/neutrino-legacy/remove" => Any(&["clients.key"]),
        "clients/{id}/neutrino-mappings" => {
            Any(&["mappings.create", "mappings.edit", "mappings.delete"])
        }
        "clients/{id}/access" | "clients/{id}/bandwidth" | "clients/{id}/runtime-extensions" => {
            match read {
                true => Any(&["page.clients"]),
                false => Any(&["clients.configure"]),
            }
        }
        "clients/{client}/logs"
        | "clients/{client}/logs.jsonl"
        | "clients/{client}/logs/events" => Any(&["clients.logs"]),
        "mappings" if read => Any(MAPPINGS),
        "active-links" | "active-links/events" | "active-links/{id}" if read => {
            Any(&["page.mappings"])
        }
        "active-links/{id}" | "active-links/{id}/bandwidth" => {
            Any(&["mappings.edit", "public.manage"])
        }
        "route-ingresses/ports" if read => Any(&["page.mappings", "page.public"]),
        "route-ingresses"
        | "route-ingresses/{id}"
        | "route-ingresses/{id}/paths"
        | "route-ingresses/{id}/paths/{path_id}"
            if read =>
        {
            Any(&["page.mappings"])
        }
        "route-ingresses" | "route-ingresses/{id}/paths" => Any(&["mappings.create"]),
        "route-ingresses/{id}" | "route-ingresses/{id}/paths/{path_id}"
            if *method == Method::DELETE =>
        {
            Any(&["mappings.delete"])
        }
        "route-ingresses/{id}" | "route-ingresses/{id}/paths/{path_id}" => Any(&["mappings.edit"]),
        "mappings" => Any(&["mappings.create"]),
        "visitor-mappings" => All(&["mappings.create", "mappings.configureVisitors"]),
        "mappings/{*path}" if *method == Method::DELETE => Any(&["mappings.delete"]),
        "mappings/{*path}" | "mapping-changes" => Any(&["mappings.edit"]),
        "mapping-actions/delete-preview/{*path}" => Any(&["mappings.delete"]),
        "mapping-actions/batch" => All(&["mappings.batch", "mappings.edit"]),
        "mapping-plan/preview" | "mapping-plan/apply" => Any(&["mappings.batch"]),
        "mapping-changes/{id}" | "mapping-versions/{*path}" => {
            Any(&["page.mappings", "page.configurationHistory"])
        }
        "mapping-rollbacks/{*path}" => Any(&["mappings.rollback"]),
        "private-access/grants" if read => Any(&["page.mappings"]),
        "private-access/grants" | "private-access/grants/revoke" | "private-access/rotate" => {
            Any(&["mappings.configure", "mappings.configureVisitors"])
        }
        "mapping-bandwidth/{*path}"
        | "mapping-quotas/{*path}"
        | "mapping-connection-quotas/{*path}"
        | "native-route-failover/{*path}"
        | "native-route-backends/{*path}"
            if read =>
        {
            Any(&["page.mappings"])
        }
        "mapping-bandwidth/{*path}"
        | "mapping-quotas/{*path}"
        | "mapping-connection-quotas/{*path}"
        | "native-route-failover/{*path}"
        | "native-route-backends/{*path}" => Any(&["mappings.configure"]),
        "mapping-visitors/{path}" if read => Any(&["page.mappings"]),
        "mapping-visitors/{path}/{device}" => Any(&["mappings.configureVisitors"]),
        "proxy-diagnostics" => Any(&["page.diagnostics"]),
        "proxy-diagnostics/link" if read => Any(&["page.diagnostics"]),
        "proxy-diagnostics/link" => Any(&["diagnostics.run"]),
        "protocol-catalog" => Any(&["page.protocols"]),
        "protocol-catalog/{id}/label" => Any(&["protocols.manage"]),
        "public-certificates/{id}/verify-domains" if *method == Method::POST => {
            Any(&["page.public", "page.mappings", "public.manage"])
        }
        "acme-settings" => Any(&["public.manage"]),
        "public-certificates/{id}/issuance/credentials"
        | "public-domains/{host}/renewal/credentials"
            if read =>
        {
            Any(&["public.manage"])
        }
        // 签发配置含联系邮箱和凭据状态，仅向有公网管理权限的账号开放。
        "public-certificates/{id}/issuance" if read || *method == Method::PUT => {
            Any(&["public.manage"])
        }
        "public-certificates/{id}/issuance/run" if *method == Method::POST => {
            Any(&["public.manage"])
        }
        "public-domains"
        | "public-domains/{host}"
        | "public-certificates"
        | "public-domains/{host}/renewal"
        | "public-domains/{host}/renewal/logs"
        | "public-routes"
        | "public-routes/ports"
        | "public-routes/{id}"
            if read =>
        {
            Any(&["page.public", "page.mappings"])
        }
        "public-domains"
        | "public-domains/delete"
        | "public-certificates"
        | "public-certificates/{id}"
        | "public-certificates/delete"
        | "public-domains/{host}"
        | "public-domains/{host}/certificate-binding"
        | "public-domains/{host}/certificate"
        | "public-domains/{host}/certificate/history"
        | "public-domain-certificates/fullchain"
        | "public-domain-certificates/private-key"
        | "public-certificates/{id}/material"
        | "public-certificates/{id}/download"
        | "public-domains/{host}/renewal"
        | "public-domains/{host}/renewal/run"
        | "public-routes"
        | "public-routes/{id}" => Any(&["public.manage"]),
        "public-routes/{id}/security-group" => Any(&["public.manage"]),
        "clients/{id}/security-group" => {
            Any(&["clients.configure", "mappings.edit", "security.manage"])
        }
        "endpoints/{id}/security-group" => Any(&["endpoints.manage", "security.manage"]),
        "port-resources/available" => Any(&["page.ports", "mappings.create", "mappings.edit"]),
        "port-resources/entries/{port}/test" => Any(&["page.ports"]),
        "port-resources"
        | "port-resources/groups"
        | "port-resources/groups/{id}"
        | "port-resources/entries" => match read {
            true => Any(&["page.ports"]),
            false => Any(&["ports.manage"]),
        },
        // 客户端详情中的安全组绑定需要读取安全组目录，即使账号没有单独打开安全组菜单。
        "security-groups" if read => Any(&[
            "page.security",
            "page.public",
            "page.mappings",
            "page.clients",
            "page.endpoints",
        ]),
        "security-groups/{id}/preview" | "security-groups/{id}/impact" => Any(&["page.security"]),
        "security-groups"
        | "security-groups/{id}"
        | "security-groups/{id}/disable"
        | "security-groups/{id}/enable"
        | "security-groups/{id}/replace" => Any(&["security.manage"]),
        "security-bindings/{*path}" => Any(&["mappings.edit", "security.manage"]),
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
        "notification-templates" | "notification-templates/{kind}" if read => {
            Any(&["page.notifications"])
        }
        "notification-templates/{kind}/{event_type}/{phase}/preview" if *method == Method::POST => {
            Any(&["page.notifications"])
        }
        "notification-channels/{id}/templates"
        | "notification-channels/{id}/templates/{event_type}/{phase}"
        | "notification-channels/{id}/templates/{event_type}/{phase}/preview" => {
            All(&["page.notifications", "notifications.manage"])
        }
        "notification-channels"
        | "notification-channels/{id}"
        | "notification-channels/{id}/test"
        | "alert-rules"
        | "alert-rules/{id}"
        | "alert-rules/preview"
        | "notification-deliveries/{id}/retry" => Any(&["notifications.manage"]),
        "operations/alert-events" if read => Any(&["page.monitoring"]),
        "history/traffic" => Any(&["page.traffic"]),
        "history/traffic.csv"
        | "history/traffic/exports"
        | "history/traffic/exports/{id}"
        | "history/traffic/exports/{id}/download" => Any(&["traffic.export"]),
        // 连接活动日志按流量、映射和安全组页面授权读取，避免新增独立权限点导致旧角色看不到日志。
        "history/activity"
        | "history/activities"
        | "history/activity/{id}"
        | "security-groups/{id}/activity"
        | "security-groups/{id}/activities" => Any(&[
            "page.traffic",
            "page.mappings",
            "page.public",
            "page.security",
        ]),
        "activity/settings" => Any(&["page.traffic"]),
        "history/audit" => Any(&["page.audit"]),
        "availability/{*path}" => Any(&["page.monitoring", "page.mappings"]),
        "history/configuration" => Any(&["page.configurationHistory"]),
        // DDNS 任务属于客户端资源。公网回显端点由客户端探测使用，不要求管理会话。
        "ddns/echo" => Baseline,
        "ddns" | "ddns/credentials" if read => Any(&["page.clients"]),
        "ddns/{id}/record" if *method == Method::PUT => Any(&["clients.configure"]),
        "ddns"
        | "ddns/{id}"
        | "ddns/{id}/observations"
        | "ddns/credentials"
        | "ddns/credentials/{id}" => Any(&["clients.configure"]),
        // 浏览器终端只允许访问当前账号拥有的原生 TCP 映射，映射页面权限作为
        // 管理层的最小授权边界，处理器继续校验具体映射归属和票据归属。
        "web-terminal/tickets" | "web-terminal/tickets/{id}" | "web-terminal/session" => {
            Any(&["page.mappings"])
        }
        "waf/policy" if read => Any(&["page.security"]),
        "waf/policy" => Any(&["security.manage"]),
        "waf/catalog" if read => Any(&["page.security"]),
        "waf/catalog" => Any(&["security.manage"]),
        "waf/clients" | "waf/clients/{id}" if read => Any(&["page.security"]),
        "waf/clients" | "waf/clients/{id}" => Any(&["security.manage"]),
        "waf/endpoints" | "waf/endpoints/{id}" if read => Any(&["page.security", "page.endpoints"]),
        "waf/endpoints" | "waf/endpoints/{id}" => Any(&["security.manage", "endpoints.manage"]),
        "waf/routes" if read => Any(&["page.security"]),
        "waf/routes" => Any(&["security.manage"]),
        "firewall/knock/verify" => Baseline,
        "firewall/knock/issue" | "firewall/guard" | "firewall/nftables/render" => {
            Any(&["security.manage"])
        }
        "jobs" | "jobs/runs" => Any(&["page.jobs"]),
        "jobs/preview" | "jobs/{id}" | "jobs/{id}/run" => Any(&["jobs.manage"]),
        "clients/{id}/rotation"
        | "rotation-capabilities"
        | "gateway-rotation/{id}"
        | "rotation-operations/{id}" => Any(&["page.rotation"]),
        "gateway-rotation" | "material-rotation" if read => Any(&["page.rotation"]),
        "gateway-rotation"
        | "gateway-rotation/policy"
        | "gateway-rotation/{id}/actions"
        | "material-rotation"
        | "material-rotation/{id}/actions"
        | "clients/{id}/rotate"
        | "clients/{id}/rotation-policy"
        | "clients/{id}/revoke"
        | "clients/{id}/rotation/{operation}/actions"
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
