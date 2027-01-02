//! 历史流量和维护任务接口契约。

use super::{Access, array, nullable, object, parameter, reference, uuid_schema};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let int = json!({"type":"integer","format":"int64"});
    let job = parameter(
        "id",
        "path",
        true,
        json!({"type":"string","description":"内置任务标识"}),
    );
    let mut filters = vec![
        parameter(
            "period",
            "query",
            true,
            json!({"type":"string","enum":["minute","hour","day","month"]}),
        ),
        parameter(
            "from",
            "query",
            true,
            json!({"type":"integer","format":"int64","minimum":0,"description":"起始 Unix 毫秒，包含"}),
        ),
        parameter(
            "until",
            "query",
            true,
            json!({"type":"integer","format":"int64","minimum":1,"description":"结束 Unix 毫秒，不包含，须大于 from"}),
        ),
        parameter(
            "dimension",
            "query",
            false,
            json!({"type":"string","enum":["global","account","endpoint","device","credential","mapping","node"],"default":"account","description":"全局、账号、端点、客户端、凭据版本、穿透业务或网关节点"}),
        ),
        parameter(
            "source",
            "query",
            false,
            json!({"type":"string","enum":["relay","direct"],"default":"relay","description":"直连仅支持账号与设备维度"}),
        ),
        parameter(
            "owner",
            "query",
            false,
            json!({"type":"string","description":"普通账号仅能查询当前归属，系统管理员可指定账号"}),
        ),
        parameter(
            "device",
            "query",
            false,
            json!({"type":"string","format":"uuid","description":"仅供设备维度使用"}),
        ),
        parameter(
            "resource",
            "query",
            false,
            json!({"type":"string","description":"凭据维度使用设备 UUID/代次，穿透业务维度使用映射路径，端点维度使用端点编号，节点维度使用节点标识"}),
        ),
        parameter(
            "keyword",
            "query",
            false,
            json!({"type":"string","maxLength":128,"description":"按账号、客户端标识或名称以及当前维度资源值搜索"}),
        ),
        parameter(
            "order",
            "query",
            false,
            json!({"type":"string","enum":["newest","oldest"],"default":"newest","description":"时间桶的排序方向，同一时间桶内按账号和资源升序"}),
        ),
    ];
    let mut export = Access::Read.operation(
        "exportTraffic",
        "分批导出命中筛选条件的全部 CSV 记录",
        &filters,
        None,
        json!({}),
    );
    export["responses"]["200"]["content"] =
        json!({"text/csv":{"schema":{"type":"string","format":"binary"}}});
    export["description"] = json!(
        "直连导出含上报状态。无法确定字节量的时间桶保留为空，未结算连接数按连接建立时间归属。"
    );
    export["responses"]["200"]["headers"]["Content-Disposition"] =
        json!({"schema":{"type":"string"}});
    export["responses"]["503"] = super::error("首批查询超时或暂时无法导出");
    let mut background_download = export.clone();
    background_download["operationId"] = json!("downloadTrafficExport");
    background_download["summary"] = json!("下载后台导出文件");
    let properties = filters
        .iter()
        .filter_map(|parameter| {
            Some((
                parameter["name"].as_str()?.to_owned(),
                parameter["schema"].clone(),
            ))
        })
        .collect();
    filters.push(parameter(
        "limit",
        "query",
        false,
        json!({"type":"integer","minimum":1,"maximum":200,"description":"指定后启用游标分页"}),
    ));
    filters.push(parameter("cursor", "query", false, json!({"type":"string","description":"传入上一页返回的 v2 next_cursor，并同时指定 limit。保持查询筛选、排序和授权范围"})));
    let paths = &mut document["paths"];
    let activity_filters = vec![
        parameter(
            "source_ip",
            "query",
            false,
            json!({"type":"string","description":"来源 IPv4 或 IPv6 地址"}),
        ),
        parameter(
            "source_cidr",
            "query",
            false,
            json!({"type":"string","description":"来源 CIDR，例如 192.168.0.0/16"}),
        ),
        parameter(
            "from",
            "query",
            false,
            json!({"type":"integer","format":"int64","minimum":0}),
        ),
        parameter(
            "to",
            "query",
            false,
            json!({"type":"integer","format":"int64","minimum":1}),
        ),
        parameter(
            "security_action",
            "query",
            false,
            json!({"type":"string","enum":["allow","deny"]}),
        ),
        parameter(
            "status",
            "query",
            false,
            json!({"type":"string","maxLength":16}),
        ),
        parameter(
            "mapping_path",
            "query",
            false,
            json!({"type":"string","maxLength":128}),
        ),
        parameter(
            "endpoint_id",
            "query",
            false,
            json!({"type":"string","maxLength":36,"description":"入口 Endpoint 编号，留空表示服务器入口和所有 Endpoint"}),
        ),
        parameter(
            "route_mode",
            "query",
            false,
            json!({"type":"string","enum":["endpoint_direct","server_relay","unreported"],"description":"Endpoint 到客户端的实际路径。unreported 表示尚未收到可信路径回执"}),
        ),
        parameter("security_group_id", "query", false, uuid_schema()),
        parameter(
            "page",
            "query",
            false,
            json!({"type":"integer","minimum":1,"default":1}),
        ),
        super::page_size_parameter(),
    ];
    paths["/history/activity"] = json!({"get":Access::Read.operation("activityLogs", "查询连接活动日志", &activity_filters, None, reference("ActivityPage"))});
    paths["/history/activities"] = paths["/history/activity"].clone();
    paths["/history/activity/{id}"] = json!({"get":Access::Read.operation("activityLog", "读取连接活动详情", &[parameter("id","path",true,uuid_schema())], None, reference("ActivityLog"))});
    paths["/security-groups/{id}/activity"] = json!({"get":Access::Read.operation("securityGroupActivity", "查询经过安全组的连接活动", &[parameter("id","path",true,uuid_schema())], None, reference("ActivityPage"))});
    paths["/security-groups/{id}/activities"] = paths["/security-groups/{id}/activity"].clone();
    paths["/activity/settings"] = json!({
        "get":Access::Read.operation("activityRetention", "读取连接活动日志保留设置", &[], None, reference("ActivityRetention")),
        "put":Access::MaintenanceWrite.operation("saveActivityRetention", "保存连接活动日志保留天数", &[], Some(object(&["retention_days"],json!({"retention_days":{"type":"integer","minimum":1,"maximum":3650}}))), reference("ActivityRetention"))
    });
    paths["/history/traffic"] = json!({"get":Access::Read.operation("trafficHistory", "按时间窗口及资源维度查询流量", &filters, None, reference("TrafficReport"))});
    paths["/history/traffic.csv"] = json!({"get":export});
    background_exports(paths, Value::Object(properties), background_download);
    paths["/jobs"] = json!({"get":Access::MaintenanceRead.operation("listJobs", "列出维护任务", &[], None, array("OperationJob"))});
    paths["/jobs/runs"] = json!({"get":Access::MaintenanceRead.operation("listJobRuns", "按关键字和状态分页查询维护任务执行记录", &[
        parameter("job_id","query",false,json!({"type":"string","maxLength":40})),
        parameter("trigger_type","query",false,json!({"type":"string","enum":["manual","scheduled"]})),
        parameter("status","query",false,json!({"type":"string","maxLength":16})),
        parameter("keyword","query",false,json!({"type":"string","maxLength":384})),
        parameter("keyword_codes","query",false,json!({"type":"string","maxLength":4096})),
        parameter("page","query",false,json!({"type":"integer","minimum":1,"maximum":2147483647,"default":1})),
        super::page_size_parameter(),
    ], None, object(&["items","total","page","page_size"],json!({
        "items":array("JobRun"),"total":int,"page":int,"page_size":int,
    })))});
    paths["/jobs/preview"] = json!({"post":Access::MaintenanceWrite.operation("previewJobSchedule", "预览维护任务的五次执行时间", &[], Some(
        object(&["cron","timezone"],json!({"cron":{"type":"string"},"timezone":{"type":"string"}}))
    ), object(&["times"],json!({"times":{"type":"array","items":int}})))});
    paths["/jobs/{id}"] = json!({"put":Access::MaintenanceWrite.operation("updateJob", "按版本更新维护任务", std::slice::from_ref(&job), Some(
        object(&["cron","timezone","enabled","revision"],json!({"cron":{"type":"string"},"timezone":{"type":"string"},
            "enabled":{"type":"boolean"},"revision":int}))
    ), object(&["updated"],json!({"updated":{"type":"boolean"}})))});
    paths["/jobs/{id}/run"] = json!({"post":Access::MaintenanceWrite.operation("runJob", "立即执行维护任务", &[job], None, reference("JobRun"))});
    let schemas = &mut document["components"]["schemas"];
    schemas["TrafficExport"] = object(
        &["id", "status", "error"],
        json!({"id":super::uuid_schema(), "status":{"type":"string","enum":["pending","ready","failed"]},
            "error":nullable("string")}),
    );
    schemas["TrafficReport"] = object(
        &[
            "timezone",
            "source",
            "truncated",
            "has_more",
            "next_cursor",
            "collection",
            "totals",
            "rows",
        ],
        json!({
            "timezone":{"type":"string"},"source":{"type":"string","enum":["relay","direct"]},
            "truncated":{"type":"boolean"},"has_more":{"type":"boolean"},"next_cursor":nullable("string"),"totals":reference("TrafficTotals"),"rows":array("TrafficRow"),
            "collection":{"description":"当前响应网关的采集进度。仅向平台管理员和运维人员的中继报表返回对象。",
                "anyOf":[reference("TrafficCollection"),{"type":"null"}]}
        }),
    );
    schemas["TrafficTotals"] = object(
        &[
            "bytes_up",
            "bytes_down",
            "datagrams_up",
            "datagrams_down",
            "unsettled",
        ],
        json!({
            "bytes_up":reference("Decimal"),"bytes_down":reference("Decimal"),
            "datagrams_up":reference("Decimal"),"datagrams_down":reference("Decimal"),
            "unsettled":nullable_counter()
        }),
    );
    schemas["TrafficCollection"] = object(
        &[
            "observed_at",
            "last_completed_at",
            "scan_age_ms",
            "pending_batch_age_ms",
        ],
        json!({
            "observed_at":{"type":"integer","format":"int64","description":"观测时刻，Unix 毫秒。"},
            "last_completed_at":{"type":["integer","null"],"format":"int64",
                "description":"本次网关运行期间最近完成一轮扫描和提交的时刻，Unix 毫秒。尚无完成记录为 null。"},
            "scan_age_ms":{"type":["integer","null"],"format":"int64","minimum":0,
                "description":"未完成扫描自开始起经过的毫秒数。空闲时为 null。"},
            "pending_batch_age_ms":{"type":["integer","null"],"format":"int64","minimum":0,
                "description":"待确认批次自采样起经过的毫秒数。无待确认批次时为 null。"}
        }),
    );
    schemas["TrafficRow"] = object(
        &[
            "owner",
            "device",
            "resource",
            "bucket",
            "bytes_up",
            "bytes_down",
            "datagrams_up",
            "datagrams_down",
            "unsettled",
            "provider_matched",
            "provider_mismatched",
            "reporting",
        ],
        json!({
            "owner":{"type":"string"},"device":{"type":"string"},"resource":nullable("string"),"bucket":int,
            "bytes_up":nullable_counter(),"bytes_down":nullable_counter(),"datagrams_up":reference("Decimal"),
            "datagrams_down":reference("Decimal"),"unsettled":nullable_counter(),
            "provider_matched":nullable_counter(),"provider_mismatched":nullable_counter(),
            "reporting":{"type":"string","enum":["gateway_observed","endpoint_reported","endpoint_unsettled","endpoint_unreported"],
                "description":"网关观测、已收到端点报告、已收到报告且本桶有未结算连接、或本桶有未结算连接但缺少字节样本。未结算计数仅覆盖本桶建立的连接。"}
        }),
    );
    schemas["OperationJob"] = object(
        &["id", "cron", "timezone", "enabled", "next_at", "revision"],
        json!({
            "id":{"type":"string"},"cron":{"type":"string"},"timezone":{"type":"string"},"enabled":{"type":"integer","enum":[0,1]},
            "next_at":int,"revision":int
        }),
    );
    schemas["JobRun"] = object(
        &[
            "id",
            "job_id",
            "trigger_type",
            "scheduled_at",
            "started_at",
            "finished_at",
            "status",
            "result_text",
        ],
        json!({
            "id":{"type":"string"},"job_id":{"type":"string"},"trigger_type":{"type":"string"},
            "scheduled_at":int,"started_at":int,"finished_at":int,"status":{"type":"string"},"result_text":{"type":"string"}
        }),
    );
    schemas["ActivityLog"] = object(
        &[
            "id",
            "owner",
            "mapping_path",
            "endpoint_id",
            "route_mode",
            "source_ip",
            "started_at",
            "status",
        ],
        json!({
            "id":uuid_schema(),"owner":{"type":"string"},"mapping_path":{"type":"string"},"mapping_label":{"type":"string"},"mapping_kind":{"type":"string"},"transport":{"type":"string"},"public_route":{"type":"string"},"endpoint_id":{"type":"string"},"endpoint_label":{"type":"string"},"endpoint_path":{"type":"string"},"route_mode":{"type":"string","enum":["endpoint_direct","server_relay",""]},"provider":{"type":"string"},"provider_label":{"type":"string"},"visitor":{"type":"string"},"visitor_label":{"type":"string"},"target":{"type":"string"},"source_ip":{"type":"string"},"source_port":{"type":"integer"},"source_address":{"type":"string"},"ip_country":{"type":"string"},"ip_region":{"type":"string"},"ip_isp":{"type":"string"},"ip_asn":{"type":"string"},"security_group_id":{"type":"string"},"security_group_name":{"type":"string"},"security_action":{"type":"string","enum":["allow","deny"]},"security_rule_index":{"type":"integer"},"security_rule_cidr":{"type":"string"},"security_rule_action":{"type":"string"},"security_protocol":{"type":"string"},"security_port_start":{"type":"integer"},"security_port_end":{"type":"integer"},"started_at":{"type":"integer","format":"int64"},"established_at":{"type":["integer","null"],"format":"int64"},"disconnected_at":{"type":["integer","null"],"format":"int64"},"duration_ms":{"type":"integer","minimum":0},"bytes_up":{"type":"integer","minimum":0},"bytes_down":{"type":"integer","minimum":0},"datagrams_up":{"type":"integer","minimum":0},"datagrams_down":{"type":"integer","minimum":0},"status":{"type":"string"},"close_reason":{"type":"string"}
        }),
    );
    schemas["ActivityPage"] = object(
        &["rows", "items", "total", "page", "page_size", "has_more"],
        json!({"rows":array("ActivityLog"),"items":array("ActivityLog"),"total":{"type":"integer","minimum":0},"page":{"type":"integer","minimum":1},"page_size":{"type":"integer","minimum":1,"maximum":100},"has_more":{"type":"boolean"}}),
    );
    schemas["ActivityRetention"] = object(
        &["retention_days", "unit"],
        json!({"retention_days":{"type":"integer","minimum":1,"maximum":3650},"unit":{"const":"day"},"default_days":{"type":"integer","const":30}}),
    );
}

fn background_exports(paths: &mut Value, properties: Value, mut download: Value) {
    let id = parameter("id", "path", true, super::uuid_schema());
    let guard = parameter(
        "X-Xigexb-Request",
        "header",
        true,
        json!({"type":"string","enum":["1"]}),
    );
    let status = Access::Read.operation(
        "trafficExportStatus",
        "查询后台导出进度",
        std::slice::from_ref(&id),
        None,
        reference("TrafficExport"),
    );
    let mut create = Access::Read.operation(
        "createTrafficExport",
        "提交后台流量导出",
        std::slice::from_ref(&guard),
        Some(object(&["period", "from", "until"], properties)),
        reference("TrafficExport"),
    );
    create = super::success(create, "202", "已受理");
    create["responses"]["429"] = super::error("后台导出队列已满");
    let remove = super::success(
        Access::Read.operation(
            "removeTrafficExport",
            "取消并清除后台导出",
            &[id.clone(), guard],
            None,
            json!({}),
        ),
        "204",
        "任务已清除",
    );
    download["parameters"] = status["parameters"].clone();
    download["description"] = json!("导出文件仅向原提交凭据及当前授权范围开放。");
    download["responses"]["404"] = super::error("任务不存在或已过期");
    download["responses"]["409"] = super::error("文件尚不可下载");
    download["responses"]
        .as_object_mut()
        .expect("导出响应定义")
        .remove("503");
    paths["/history/traffic/exports"] = json!({"post":create});
    paths["/history/traffic/exports/{id}"] = json!({"get":status,"delete":remove});
    paths["/history/traffic/exports/{id}/download"] = json!({"get":download});
}

fn nullable_counter() -> Value {
    json!({"anyOf":[reference("Decimal"),{"type":"null"}]})
}
