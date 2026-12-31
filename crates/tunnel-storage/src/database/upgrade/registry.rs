//! 已发布格式的签名、迁移计划和各来源缺少的表清单。

use super::{MigrationPlan, MigrationStep};

// v0.0.1、v0.0.2 和 v0.0.3 的数据库定义完全相同，三版共用此源格式签名。
// 后续版本如果改变持久化结构，必须将正式发布前的签名和对应迁移步骤追加到注册表。
pub(super) const V001_SIGNATURE: &str = "CX36aDVTXlnEL70pGRHeLtSOVRG5CohWV58WYrHBSQg";
pub(super) const V002_SIGNATURE: &str = V001_SIGNATURE;
pub(super) const V003_SIGNATURE: &str = V001_SIGNATURE;
// v0.0.4 已包含公网入口和 ACME 相关结构，但尚未包含连接活动日志表。
pub(super) const V004_SIGNATURE: &str = "3S00IeSDBLtn6OW7W6qGMWCsyzCl83Ms8IyHH73kngg";
// v0.0.5 的结构没有新增表，但其格式签名已绑定发布版本，避免旧程序回接。
pub(super) const V005_SIGNATURE: &str = "oPcOtnr9q2am90HKHlKskvw-P0VBMSRy49roSmtITH8";
// 版本别名用于保留发布记录。相同结构的版本共用一个迁移处理器，不能根据签名伪造具体来源版本。
pub(super) const LEGACY_SOURCES: &[(&str, &str)] = &[
    ("v0.0.1", V001_SIGNATURE),
    ("v0.0.2", V002_SIGNATURE),
    ("v0.0.3", V003_SIGNATURE),
];
pub(super) const LEGACY_SOURCE_LABEL: &str = "v0.0.1-v0.0.3";
pub(super) const V004_SOURCES: &[(&str, &str)] = &[("v0.0.4", V004_SIGNATURE)];
pub(super) const V004_SOURCE_LABEL: &str = "v0.0.4";
pub(super) const V005_SOURCE_LABEL: &str = "v0.0.5";
pub(super) const V005_SOURCES: &[(&str, &str)] = &[("v0.0.5", V005_SIGNATURE)];
// v0.0.6 的源签名在 v0.0.6 发布时由当前结构和版本号生成，升级时仅接受该签名。
pub(super) const V006_SOURCE_LABEL: &str = "v0.0.6";
pub(super) const V006_SIGNATURE: &str = "L0lylDjjosYJ4Egs6QQaSSfR-Q8XnmRts0pouXzUkDk";
pub(super) const V006_SOURCES: &[(&str, &str)] = &[("v0.0.6", V006_SIGNATURE)];
// v0.0.7 已完成全部结构迁移，v0.0.8 只需在事务内切换格式签名。
pub(super) const V007_SOURCE_LABEL: &str = "v0.0.7";
pub(super) const V007_SIGNATURE: &str = "5_cOLacfewxNWiyx5jUY2blyb7dvejUl4JSErT480Ng";
pub(super) const V007_SOURCES: &[(&str, &str)] = &[("v0.0.7", V007_SIGNATURE)];
// v0.0.8 与当前版本的表和索引定义相同，只需在事务内登记新的格式签名。
pub(super) const V008_SOURCE_LABEL: &str = "v0.0.8";
pub(super) const V008_SIGNATURE: &str = "3qkZ3bxIDJd1n0csG91xWt0eEe3VA9tNfuxOJVborzc";
pub(super) const V008_SOURCES: &[(&str, &str)] = &[("v0.0.8", V008_SIGNATURE)];
// 正式 v0.0.9 镜像实际登记的格式签名。v0.0.10 升级时补建安全组顺序索引并切换当前签名。
pub(super) const V009_SOURCE_LABEL: &str = "v0.0.9";
pub(super) const V009_SIGNATURE: &str = "R0o7dbMIiFyP9gHe9Z2GP0M2NH-XSxYYNVQQuwsi-iY";
// 早期 v0.0.9 预发布构建曾使用另一份等价结构签名，保留兼容入口并继续执行完整目录校验。
pub(super) const V009_COMPAT_SIGNATURE: &str = "njwNr7nFgusQE-h0avl1bDpzwbHkPVYaD_LhLydxs-w";
pub(super) const V009_SOURCES: &[(&str, &str)] = &[
    ("v0.0.9", V009_SIGNATURE),
    ("v0.0.9", V009_COMPAT_SIGNATURE),
];

// 每次改变持久化结构时新增一个计划和对应的执行分支，保留已发布计划以支持跨版本直升。
pub(super) const MIGRATIONS: &[MigrationPlan] = &[
    MigrationPlan {
        label: LEGACY_SOURCE_LABEL,
        sources: LEGACY_SOURCES,
        step: MigrationStep::LegacyToCurrent,
    },
    MigrationPlan {
        label: V004_SOURCE_LABEL,
        sources: V004_SOURCES,
        step: MigrationStep::V004ToCurrent,
    },
    MigrationPlan {
        label: V005_SOURCE_LABEL,
        sources: V005_SOURCES,
        step: MigrationStep::V005ToCurrent,
    },
    MigrationPlan {
        label: V006_SOURCE_LABEL,
        sources: V006_SOURCES,
        step: MigrationStep::V006ToCurrent,
    },
    MigrationPlan {
        label: V007_SOURCE_LABEL,
        sources: V007_SOURCES,
        step: MigrationStep::V007ToCurrent,
    },
    MigrationPlan {
        label: V008_SOURCE_LABEL,
        sources: V008_SOURCES,
        step: MigrationStep::V008ToCurrent,
    },
    MigrationPlan {
        label: V009_SOURCE_LABEL,
        sources: V009_SOURCES,
        step: MigrationStep::V009ToCurrent,
    },
];
/// 当前版本相对于已发布历史版本新增的全部表。安装时按 IF NOT EXISTS 重入创建。
pub(super) const TARGET_NEW_TABLES: [&str; 13] = [
    "public_domain_certificate_history",
    "public_domain_acme_members",
    "public_domain_acme_logs",
    "acme_settings",
    "public_web_port_grants",
    "connection_activity",
    "public_certificates",
    "public_certificate_domains",
    "public_certificate_history",
    "ddns_tasks",
    "native_route_connection_quota",
    "ddns_provider_credentials",
    "native_route_failover",
];
/// v0.0.6 的正式结构尚未拆分独立SSL证书，当前版本需要先创建SSL证书表，
/// 再补建 DDNS、连接配额、凭据和原生故障转移等运行能力表。
pub(super) const V006_NEW_TABLES: [&str; 7] = [
    "public_certificates",
    "public_certificate_domains",
    "public_certificate_history",
    "ddns_tasks",
    "native_route_connection_quota",
    "ddns_provider_credentials",
    "native_route_failover",
];
/// v0.0.5 已有活动日志，SSL证书和当前运行能力表仍需补建。
pub(super) const V005_NEW_TABLES: [&str; 7] = [
    "public_certificates",
    "public_certificate_domains",
    "public_certificate_history",
    "ddns_tasks",
    "native_route_connection_quota",
    "ddns_provider_credentials",
    "native_route_failover",
];
/// v0.0.4 还没有连接活动日志，其余新增表与 v0.0.5 相同。
pub(super) const V004_NEW_TABLES: [&str; 8] = [
    "connection_activity",
    "public_certificates",
    "public_certificate_domains",
    "public_certificate_history",
    "ddns_tasks",
    "native_route_connection_quota",
    "ddns_provider_credentials",
    "native_route_failover",
];
