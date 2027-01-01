//! 渠道、告警规则和异步投递操作契约。

mod templates;

use super::{Access, array, nullable, object, parameter, path_uuid, reference, success};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    templates::register(document);
    let id = path_uuid("id");
    let int = json!({"type":"integer","format":"int64"});
    let revision = parameter("revision", "query", true, int.clone());
    let limit = parameter(
        "limit",
        "query",
        false,
        json!({"type":"integer","format":"int64","default":100,"description":"服务端将结果上限收敛至 1 到 500"}),
    );
    let channel_fields = json!({"name":{"type":"string"},"kind":reference("NotificationChannelKind"),"enabled":{"type":"boolean"},
        "config":{"type":["object","null"],"writeOnly":true,"description":"渠道配置随渠道类型校验，正文格式由渠道类型决定"},"revision":int});
    let paths = &mut document["paths"];
    paths["/notification-channels"] = json!({
        "get":Access::Read.operation("listNotificationChannels", "列出脱敏通知渠道和投递可用状态", &[], None, object(
            &["enabled","channels"], json!({"enabled":{"type":"boolean"},"channels":array("NotificationChannel")})
        )),
        "post":success(Access::Write.operation("createNotificationChannel", "创建通知渠道", &[], Some(object(
            &["name","kind","enabled","config"],channel_fields.clone()
        )), reference("NotificationChannel")), "201", "渠道已创建")
    });
    paths["/notification-channels/{id}"] = json!({
        "get":Access::Read.operation("notificationChannel", "读取脱敏通知渠道、引用规则与最近五条投递", std::slice::from_ref(&id), None, reference("NotificationChannelDetails")),
        "put":Access::Write.operation("updateNotificationChannel", "按版本修改渠道，切换渠道类型时提交完整配置", std::slice::from_ref(&id), Some(object(
            &["name","kind","enabled","revision"],channel_fields
        )), reference("NotificationChannel")),
        "delete":success(Access::Write.operation("deleteNotificationChannel", "按版本删除通知渠道", &[id.clone(),revision.clone()], None, json!({})), "204", "渠道已删除")
    });
    paths["/notification-channels/{id}/test"] = json!({
        "post":success(Access::Write.operation("testNotificationChannel", "排队发送渠道测试通知", std::slice::from_ref(&id), None, reference("OperationId")), "202", "测试通知已入队")
    });
    paths["/alert-rules"] = json!({
        "get":Access::Read.operation("listAlertRules", "列出告警规则", &[], None, object(&["rules"],json!({"rules":array("AlertRule")}))),
        "post":success(Access::Write.operation("createAlertRule", "创建告警规则，网关和数据库类规则需系统管理员", &[], Some(reference("AlertRuleInput")), reference("AlertRule")), "201", "规则已创建")
    });
    paths["/alert-rules/preview"] = json!({
        "post":Access::Write.operation("previewAlertRule", "分别渲染所选渠道的场景模板预览", &[], Some(reference("AlertRulePreviewInput")),
            object(&["previews"],json!({"previews":array("AlertRuleMessagePreview")})))
    });
    paths["/alert-rules/{id}"] = json!({
        "get":Access::Read.operation("alertRule", "读取告警规则", std::slice::from_ref(&id), None, reference("AlertRule")),
        "put":Access::Write.operation("updateAlertRule", "按版本修改告警规则，网关和数据库类规则需系统管理员", std::slice::from_ref(&id), Some(reference("AlertRuleUpdate")), reference("AlertRule")),
        "delete":success(Access::Write.operation("deleteAlertRule", "按版本删除告警规则", &[id.clone(),revision], None, json!({})), "204", "规则已删除")
    });
    paths["/alerts"] = json!({"get":Access::Read.operation("listAlerts", "查询当前账号可见的告警实例", std::slice::from_ref(&limit), None, object(&["alerts"],json!({"alerts":array("AlertInstance")})))});
    paths["/notification-deliveries"] = json!({"get":Access::Read.operation("listDeliveries", "分页查询通知投递历史", &[
        parameter("limit","query",false,json!({"type":"integer","minimum":1,"maximum":500,"description":"未传 page_size 时使用的条数上限"})),
        parameter("channel_id","query",false,super::uuid_schema()),
        parameter("event_type","query",false,json!({"type":"string","maxLength":64})),
        parameter("status","query",false,json!({"type":"string","maxLength":32})),
        parameter("keyword","query",false,json!({"type":"string","maxLength":384})),
        parameter("keyword_codes","query",false,json!({"type":"string","maxLength":4096,"description":"与检索词匹配的界面标签编码，以逗号分隔"})),
        parameter("page","query",false,json!({"type":"integer","minimum":1,"maximum":2147483647,"default":1})),
        super::page_size_parameter(),
    ], None, object(&["deliveries","backlog","total","page","page_size"],json!({
        "deliveries":array("NotificationDelivery"),"backlog":reference("NotificationBacklog"),"total":int,"page":int,"page_size":int
    })))});
    paths["/notification-deliveries/{id}/retry"] = json!({"post":success(Access::Write.operation("retryDelivery", "重新排队投递", &[id], None, reference("OperationId")), "202", "重试已入队")});
    paths["/operations/alert-events"] = json!({"get":Access::Read.operation("operationsAlertEvents", "分页列出当前账号可见的告警触发和恢复记录", &[
        parameter("since", "query", false, json!({"type":"integer","format":"int64","description":"Unix 秒，默认过去 24 小时，最多查询 30 天"})),
        parameter("severity", "query", false, json!({"type":"string","enum":["info","warning","critical"]})),
        parameter("status", "query", false, json!({"type":"string","enum":["firing","resolved"]})),
        parameter("rule_id", "query", false, super::uuid_schema()),
        parameter("keyword", "query", false, json!({"type":"string","maxLength":128,"description":"跨告警文本字段查找关键词"})),
        parameter("page", "query", false, json!({"type":"integer","minimum":1,"default":1})),
        super::page_size_parameter(),
    ], None, object(&["events","total","page","page_size"], json!({
        "events":array("AlertHistoryEvent"),"total":int,"page":int,"page_size":int
    })))});
    let schemas = &mut document["components"]["schemas"];
    schemas["AlertHistoryEvent"] = object(
        &[
            "id",
            "rule_id",
            "rule_name",
            "event_type",
            "resource",
            "severity",
            "status",
            "title",
            "body",
            "occurred_at",
            "active_since",
            "duration_secs",
        ],
        json!({
            "id":super::uuid_schema(),"rule_id":super::uuid_schema(),"rule_name":{"type":"string"},
            "event_type":{"type":"string"},"resource":{"type":"string"},"resource_name":nullable("string"),
            "severity":{"type":"string","enum":["info","warning","critical"]},
            "status":{"type":"string","enum":["firing","resolved"]},
            "title":{"type":"string"},"body":{"type":"string"},
            "occurred_at":int,"active_since":int,"duration_secs":json!({"type":["integer","null"],"format":"int64"})
        }),
    );
    schemas["NotificationBacklog"] = object(
        &[
            "queued",
            "sending",
            "retry_wait",
            "oldest_active_at",
            "owner_limit",
        ],
        json!({"queued":int,"sending":int,"retry_wait":int,
            "oldest_active_at":{"type":["integer","null"],"format":"int64"},"owner_limit":int}),
    );
    schemas["NotificationChannelKind"] =
        json!({"type":"string","enum":tunnel_notifications::templates::CHANNEL_KINDS});
    schemas["NotificationChannel"] = object(
        &["id", "name", "kind", "enabled", "revision"],
        json!({
            "id":super::uuid_schema(),"name":{"type":"string"},"kind":reference("NotificationChannelKind"),
            "enabled":{"type":"boolean"},"revision":int
        }),
    );
    schemas["NotificationChannelDetails"] = json!({"allOf":[reference("NotificationChannel"),object(
        &["references","recent_deliveries"], json!({
            "references":array("NotificationChannelReference"),
            "recent_deliveries":array("NotificationDelivery")
        })
    )]});
    schemas["NotificationChannelReference"] = object(
        &["id", "name", "enabled"],
        json!({"id":super::uuid_schema(),"name":{"type":"string"},"enabled":{"type":"boolean"}}),
    );
    let rule_input = object(
        &[
            "name",
            "event_type",
            "severity",
            "channel_ids",
            "enabled",
            "fire_after_secs",
            "recover_after_secs",
            "mute_until",
        ],
        json!({
            "name":{"type":"string"},"event_type":{"type":"string","enum":["device_offline","certificate_expiry","job_failed",
                "endpoint_offline","endpoint_heartbeat_timeout","endpoint_certificate_expiry","endpoint_ingress_apply_failed","endpoint_ingress_lease_expired","endpoint_waf_blocked","endpoint_security_blocked","endpoint_direct_fallback",
                "client_cpu_usage","client_memory_usage","client_disk_usage",
                "gateway_certificate_expiry","public_domain_certificate_expiry","gateway_rotation_failed","database_unavailable","mapping_apply_failed","p2p_fallback",
                "route_quota_threshold","native_target_unhealthy","public_target_unhealthy","flow_collection_delayed","gateway_access_failure_rate",
                "gateway_active_sessions","gateway_traffic_rate","gateway_traffic_volume","gateway_cpu_usage",
                "gateway_memory_usage","gateway_disk_usage","relay_unavailable"]},"severity":{"type":"string","enum":["info","warning","critical"]},
            "resource":nullable("string"),"channel_ids":{"type":"array","items":super::uuid_schema()},"enabled":{"type":"boolean"},
            "fire_after_secs":{"type":"integer","minimum":0,"maximum":86400,
                "description":"故障持续时间。客户端离线事件从两个心跳周期未收到心跳后开始计时。"},
            "recover_after_secs":{"type":"integer","minimum":0,"maximum":86400,
                "description":"恢复条件必须连续成立的时长，单位为秒。"},
            "mute_until":int,"policy":{"anyOf":[reference("AlertRulePolicy"),{"type":"null"}]}
        }),
    );
    let keys = ["event_type", "severity", "channel_ids"];
    let fields = &rule_input["properties"];
    let certificate_days = json!({"type":"integer","minimum":1,"maximum":90,"default":14,
        "description":"仅公网域名证书到期规则适用。提前预警天数按每条规则独立计算，省略资源时监控当前账号的全部域名证书。"});
    schemas["AlertRulePreviewInput"] = object(
        &keys,
        json!({
            "event_type":fields["event_type"],"severity":fields["severity"],"resource":fields["resource"],
            "certificate_expiry_days":certificate_days,
            "channel_ids":{"type":"array","items":super::uuid_schema(),"minItems":1,"maxItems":8,"uniqueItems":true}
        }),
    );
    schemas["AlertRuleMessagePreview"] = object(
        &["kind", "channel_id", "channel_name", "title", "body"],
        json!({"kind":{"type":"string","enum":["notification","email"]},"channel_id":super::uuid_schema(),"channel_name":{"type":"string"},"title":{"type":"string"},"body":{"type":"string"}}),
    );
    schemas["AlertRuleInput"] = rule_input;
    schemas["AlertRuleUpdate"] = json!({"allOf":[reference("AlertRuleInput"),object(&["revision"],json!({"revision":int}))]});
    schemas["AlertRule"] = json!({"allOf":[reference("AlertRuleUpdate"),object(&["id"],json!({"id":super::uuid_schema(),"resource_name":nullable("string")}))]});
    schemas["AlertRulePolicy"] = json!({"type":"object","properties":{
        "certificate_expiry_days":certificate_days,
        "metric":{"type":["object","null"],"required":["trigger","recovery","window_secs","min_samples"],"properties":{
            "trigger":{"type":"integer","minimum":1,"maximum":1000000000,
                "description":"客户端 CPU、内存、磁盘使用率按每台客户端窗口内有效样本的算术平均值判断，阈值为 1–100 的整数百分比。"},
            "recovery":{"type":"integer","minimum":0,"description":"须小于触发阈值。"},
            "window_secs":{"type":"integer","minimum":15,"maximum":300},
            "min_samples":{"type":"integer","minimum":0,"maximum":10000,
                "description":"业务接入失败率规则须大于零。客户端资源指标填 0 表示至少一个有效样本，上限为窗口秒数除以 15 向下取整。其余指标填零。"}
        }},
        "quiet_hours":{"type":["object","null"],"required":["timezone","start_minute","end_minute"],"properties":{
            "timezone":{"type":"string"},"start_minute":{"type":"integer","minimum":0,"maximum":1439},
            "end_minute":{"type":"integer","minimum":0,"maximum":1439}
        }},
        "cooldown_secs":{"type":"integer","minimum":0,"maximum":86400},
        "group_by":{"type":"string","enum":["resource","rule"]},
        "skip_unsent_recovery":{"type":"boolean","description":"仅向已尝试发送且尚未成功发送恢复的渠道补发恢复。"}
    }});
    schemas["AlertInstance"] = object(
        &[
            "id",
            "resource",
            "event_type",
            "severity",
            "status",
            "changed_at",
            "suppressed",
        ],
        json!({
            "id":super::uuid_schema(),"resource":{"type":"string"},"resource_name":nullable("string"),"event_type":{"type":"string"},"severity":{"type":"string"},
            "status":{"type":"string"},"changed_at":int,"suppressed":int
        }),
    );
    schemas["NotificationDelivery"] = object(
        &[
            "id",
            "channel_id",
            "channel_name",
            "event_type",
            "source",
            "status",
            "attempts",
            "max_attempts",
            "created_at",
            "next_at",
        ],
        json!({
            "id":super::uuid_schema(),"channel_id":super::uuid_schema(),"channel_name":{"type":"string"},"event_type":{"type":"string"},
            "source":{"type":"string","enum":["fault","recovery","test","manual"]},
            "status":{"type":"string"},"attempts":int,"max_attempts":int,"created_at":int,"next_at":int,"finished_at":nullable("integer"),
            "elapsed_ms":nullable("integer"),"result_code":nullable("string")
        }),
    );
}
