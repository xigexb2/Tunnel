//! 历史流量和维护任务接口契约。

use super::{Access, array, nullable, object, parameter, reference};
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
            json!({"type":"string","enum":["account","device","credential","mapping","node"],"default":"account"}),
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
            json!({"type":"string","description":"凭据维度使用设备 UUID/代次，映射维度使用映射路径，节点维度使用节点标识"}),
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
    filters.push(parameter(
        "limit",
        "query",
        false,
        json!({"type":"integer","minimum":1,"maximum":200,"description":"指定后启用游标分页"}),
    ));
    filters.push(parameter("cursor", "query", false, json!({"type":"string","description":"保持查询筛选、排序和授权范围，传入上一页的 next_cursor 并同时指定 limit"})));
    let paths = &mut document["paths"];
    paths["/history/traffic"] = json!({"get":Access::Read.operation("trafficHistory", "按时间窗口及资源维度查询流量", &filters, None, reference("TrafficReport"))});
    paths["/history/traffic.csv"] = json!({"get":export});
    paths["/jobs"] = json!({"get":Access::MaintenanceRead.operation("listJobs", "列出维护任务", &[], None, array("OperationJob"))});
    paths["/jobs/runs"] = json!({"get":Access::MaintenanceRead.operation("listJobRuns", "查询最近维护任务执行记录", &[], None, array("JobRun"))});
    paths["/jobs/preview"] = json!({"post":Access::MaintenanceWrite.operation("previewJobSchedule", "预览维护任务的五次执行时间", &[], Some(
        object(&["cron","timezone"],json!({"cron":{"type":"string"},"timezone":{"type":"string"}}))
    ), object(&["times"],json!({"times":{"type":"array","items":int}})))});
    paths["/jobs/{id}"] = json!({"put":Access::MaintenanceWrite.operation("updateJob", "按版本更新维护任务", std::slice::from_ref(&job), Some(
        object(&["cron","timezone","enabled","revision"],json!({"cron":{"type":"string"},"timezone":{"type":"string"},
            "enabled":{"type":"boolean"},"revision":int}))
    ), object(&["updated"],json!({"updated":{"type":"boolean"}})))});
    paths["/jobs/{id}/run"] = json!({"post":Access::MaintenanceWrite.operation("runJob", "立即执行维护任务", &[job], None, reference("JobRun"))});
    let schemas = &mut document["components"]["schemas"];
    schemas["TrafficReport"] = object(
        &[
            "timezone",
            "source",
            "truncated",
            "has_more",
            "next_cursor",
            "collection",
            "rows",
        ],
        json!({
            "timezone":{"type":"string"},"source":{"type":"string","enum":["relay","direct"]},
            "truncated":{"type":"boolean"},"has_more":{"type":"boolean"},"next_cursor":nullable("string"),"rows":array("TrafficRow"),
            "collection":{"description":"当前响应网关的采集进度。仅向平台管理员和运维人员的中继报表返回对象。",
                "anyOf":[reference("TrafficCollection"),{"type":"null"}]}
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
}

fn nullable_counter() -> Value {
    json!({"anyOf":[reference("Decimal"),{"type":"null"}]})
}
