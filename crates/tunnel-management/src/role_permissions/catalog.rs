//! 管理台页面和操作能力，以及内置角色允许分配的范围。

use serde::Serialize;
use std::{
    collections::BTreeSet,
    sync::{Arc, LazyLock},
};

pub(super) type Grants = BTreeSet<String>;
pub(super) static EMPTY_GRANTS: LazyLock<Arc<Grants>> = LazyLock::new(Arc::default);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Level {
    Read,
    Configure,
    Maintain,
    Admin,
}

#[derive(Serialize)]
pub(super) struct Capability {
    pub key: &'static str,
    label: &'static str,
    group: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<&'static str>,
    action: bool,
    #[serde(skip)]
    pub level: Level,
}

macro_rules! page {
    ($name:ident, $label:literal, $group:literal, $level:ident) => {
        Capability {
            key: concat!("page.", stringify!($name)),
            label: $label,
            group: $group,
            page: None,
            action: false,
            level: Level::$level,
        }
    };
}

macro_rules! action {
    ($page:ident.$name:ident, $label:literal, $group:literal, $level:ident) => {
        Capability {
            key: concat!(stringify!($page), ".", stringify!($name)),
            label: $label,
            group: $group,
            page: Some(concat!("page.", stringify!($page))),
            action: true,
            level: Level::$level,
        }
    };
}

pub(super) const CATALOG: &[Capability] = &[
    page!(overview, "运行概览", "运行状态", Read),
    page!(monitoring, "运维监控", "运行状态", Maintain),
    action!(monitoring.logs, "查看系统日志", "运行状态", Maintain),
    action!(
        monitoring.manageLogs,
        "配置及清理系统日志",
        "运行状态",
        Admin
    ),
    page!(clients, "列表", "客户端", Read),
    action!(clients.create, "添加客户端", "客户端", Configure),
    action!(clients.key, "查看客户端密钥", "客户端", Configure),
    action!(clients.delete, "删除客户端", "客户端", Configure),
    action!(clients.configure, "配置客户端", "客户端", Configure),
    action!(clients.logs, "查看及导出客户端日志", "客户端", Read),
    page!(geox, "GeoX 数据", "安全", Admin),
    page!(downloadProxies, "代理配置", "系统", Admin),
    page!(mqttRelays, "中继 MQTT", "资源", Read),
    action!(mqttRelays.manage, "管理 MQTT 中继", "资源", Admin),
    page!(rotation, "证书轮换", "资源", Read),
    action!(rotation.manage, "管理证书轮换", "资源", Configure),
    page!(mappings, "穿透映射", "资源", Read),
    action!(mappings.create, "新建映射", "资源", Configure),
    action!(
        mappings.configureVisitors,
        "配置访问者授权",
        "资源",
        Configure
    ),
    action!(mappings.edit, "编辑映射与启停", "资源", Configure),
    action!(mappings.delete, "删除映射", "资源", Configure),
    action!(mappings.batch, "执行批量映射计划", "资源", Configure),
    action!(mappings.rollback, "回滚映射版本", "资源", Configure),
    action!(
        mappings.configure,
        "配置映射限速、后端及授权",
        "资源",
        Configure
    ),
    page!(public, "公网域名与路由", "资源", Read),
    action!(public.manage, "管理公网域名与路由", "资源", Configure),
    page!(ports, "端口资源", "资源", Admin),
    action!(ports.manage, "管理端口资源", "资源", Admin),
    page!(targetPresets, "常用目标", "资源", Read),
    action!(targetPresets.manage, "维护常用目标", "资源", Configure),
    page!(security, "安全组", "安全", Read),
    action!(security.manage, "管理安全组及绑定", "安全", Configure),
    page!(protocols, "协议目录", "资源", Read),
    action!(protocols.manage, "管理协议标签", "资源", Maintain),
    page!(projects, "项目管理", "资源", Read),
    action!(projects.create, "创建项目", "资源", Configure),
    action!(
        projects.manage,
        "管理所属项目的成员及服务账号",
        "资源",
        Read
    ),
    page!(notifications, "通知渠道与模板", "通知", Read),
    action!(
        notifications.manage,
        "管理通知渠道、模板、告警规则和投递",
        "通知",
        Configure
    ),
    page!(diagnostics, "代理诊断", "运行状态", Read),
    action!(diagnostics.run, "发起链路探测", "运行状态", Configure),
    page!(traffic, "历史流量", "运行状态", Read),
    action!(traffic.export, "导出历史流量", "运行状态", Read),
    page!(audit, "审计记录", "系统", Read),
    page!(configurationHistory, "配置记录", "系统", Read),
    page!(jobs, "任务调度", "系统", Maintain),
    action!(jobs.manage, "修改及运行调度任务", "系统", Maintain),
    page!(securityManagement, "安全管理", "安全", Admin),
    action!(
        securityManagement.manage,
        "修改登录策略与封禁记录",
        "安全",
        Admin
    ),
    page!(accounts, "账号与权限", "系统", Admin),
    action!(accounts.manage, "管理账号与角色授权", "系统", Admin),
];

pub(super) const ROLES: [&str; 3] = ["viewer", "operator", "maintainer"];

pub(super) fn default_grants(role: &str) -> &'static Arc<Grants> {
    fn build(maximum: Level) -> Arc<Grants> {
        Arc::new(
            CATALOG
                .iter()
                .filter(|capability| capability.level <= maximum)
                .map(|capability| capability.key.to_owned())
                .collect(),
        )
    }

    // 默认角色授权固定，查询时共享构建好的权限集合。
    static READ: LazyLock<Arc<Grants>> = LazyLock::new(|| build(Level::Read));
    static CONFIGURE: LazyLock<Arc<Grants>> = LazyLock::new(|| build(Level::Configure));
    static MAINTAIN: LazyLock<Arc<Grants>> = LazyLock::new(|| build(Level::Maintain));
    static ADMIN: LazyLock<Arc<Grants>> = LazyLock::new(|| build(Level::Admin));
    match role {
        "viewer" => &READ,
        "operator" => &CONFIGURE,
        "maintainer" => &MAINTAIN,
        "admin" => &ADMIN,
        _ => &EMPTY_GRANTS,
    }
}
