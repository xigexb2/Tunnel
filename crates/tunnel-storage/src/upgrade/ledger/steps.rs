//! 冻结已发布迁移的顺序和语句，供台账校验、结构升级和跨库复制复用。

use crate::{
    bandwidth, device_rotation, gateway_rotation, history, managed_bootstrap,
    mappings::{lifecycle::versions as mapping_versions, route_quota},
    material_rotation, native_backends, notifications, private_access, protocol_catalog,
    public_ingress, resources, schema,
    upgrade::{audit_width, gateway, indexes, maintenance, native_ports, transfer},
    visitor_operations,
};

// 已发布步骤内容参与持久校验，后续结构变化应在末尾新增步骤。
pub(super) const V1: &[&str] = &[
    schema::SCHEMA,
    bandwidth::SCHEMA,
    native_backends::SCHEMA,
    device_rotation::SCHEMA,
    gateway_rotation::GATEWAY_ROTATION_SCHEMA,
    history::HISTORY_SCHEMA,
    history::FLOW_JOURNAL_SCHEMA,
    resources::RESOURCE_SCHEMA,
    visitor_operations::VISITOR_SCHEMA,
    private_access::PRIVATE_SCHEMA,
    protocol_catalog::SCHEMA,
    public_ingress::PUBLIC_SCHEMA,
    notifications::SCHEMA,
];
const V2: &[&str] = &[managed_bootstrap::SCHEMA];
const V3: &[&str] = &[gateway::SCHEMA];
const V4: &[&str] = &[material_rotation::SCHEMA];
const V5: &[&str] = &[private_access::grants::SCHEMA];
const V6: &[&str] = &[route_quota::SCHEMA];
const V7: &[&str] = &[transfer::SCHEMA];
const V8: &[&str] = &[crate::projects::SCHEMA];
const V9: &[&str] = &[audit_width::DDL];
const V10: &[&str] = &[
    crate::mappings::lifecycle::SCHEMA,
    crate::mappings::relay_protocol::SCHEMA,
    crate::native_backends::HEALTH_SCHEMA,
];
const V11: &[&str] = crate::ssh_grants::SCHEMA;
const V12: &[&str] = &[crate::mappings::ownership::SCHEMA];
const V13: &[&str] = &[crate::mappings::relay_compression::SCHEMA];
const V14: &[&str] = crate::accounts::access::SCHEMA;
const V15: &[&str] = &[crate::visitor_operations::managed::SCHEMA];
const V16: &[&str] = &[crate::device_extensions::SCHEMA];
const V17: &[&str] = &[
    crate::configuration_history::SCHEMA,
    crate::visitor_operations::audit::SCHEMA,
    crate::device_logs::SCHEMA,
    indexes::HISTORY,
];
const V18: &[&str] = &[native_ports::DDL, crate::mappings::native_ports::SCHEMA];
const V19: &[&str] = &[crate::visitor_operations::xtcp_retry::SCHEMA];
const V20: &[&str] = &[
    history::FLOW_ATTRIBUTION_SCHEMA,
    notifications::RULE_POLICY_SCHEMA,
];
const V21: &[&str] = &[mapping_versions::SCHEMA, mapping_versions::BACKFILL];
const V22: &[&str] = &[maintenance::recovery::SCHEMA];
const V23: &[&str] = &[crate::rotation_authorization::SCHEMA];
const V24: &[&str] = &[history::FLOW_DIRECT_REPORT_SCHEMA];
const V25: &[&str] = &[notifications::JOB_EVENT_SCHEMA];
const V26: &[&str] = &[
    history::FLOW_DIRECT_PROVIDER_AUDIT_SCHEMA,
    visitor_operations::MANAGED_VISITOR_XTCP_FALLBACK_SCHEMA,
];
const V27: &[&str] = &[material_rotation::REQUEST_SCHEMA];
const V28: &[&str] = &[history::FLOW_DIRECT_PROVIDER_REPLAY_SCHEMA];
const V29: &[&str] = &[notifications::ALERT_HISTORY_SCHEMA];
const V30: &[&str] = super::client_registry::DECLARATIONS;
const V31: &[&str] = &[notifications::TEMPLATE_SCHEMA];
const V32: &[&str] = &[crate::mappings::target::SCHEMA];
const V33: &[&str] = &[public_ingress::CERTIFICATE_SCHEMA];
const V34: &[&str] = &[public_ingress::ingresses::SCHEMA];
const V35: &[&str] = &[public_ingress::acme::SCHEMA];
const V36: &[&str] = &[crate::device_key::CERTIFICATE_BUNDLE_SCHEMA];
const V37: &[&str] = &[indexes::DEVICE_ROTATION];
const V38: &[&str] = &[crate::device_key::mqtt_access::SCHEMA];
const V39: &[&str] = &[crate::target_presets::SCHEMA];
const V40: &[&str] = &[public_ingress::web_ports::SCHEMA];
const V41: &[&str] = &[crate::mappings::target::VISITOR_SCHEMA];
pub(super) const STEPS: &[&[&str]] = &[
    V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17, V18, V19, V20, V21,
    V22, V23, V24, V25, V26, V27, V28, V29, V30, V31, V32, V33, V34, V35, V36, V37, V38, V39, V40,
    V41,
];
