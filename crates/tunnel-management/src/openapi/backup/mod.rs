//! 系统备份设置、记录、下载与恢复契约。

use super::{Access, array, error, object, path_uuid, reference, success, uuid_schema};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    schemas(&mut document["components"]["schemas"]);
    let paths = &mut document["paths"];
    let id = path_uuid("id");
    paths["/system/backup"]["get"] = admin(Access::AdminRead.operation(
        "getSystemBackup",
        "查询备份策略、已有备份与恢复进度",
        &[],
        None,
        reference("SystemBackup"),
    ));
    let mut save = admin(Access::AdminWrite.operation(
        "saveSystemBackupSettings",
        "保存备份时间、保留天数和存储配置",
        &[],
        Some(reference("BackupSettingsInput")),
        reference("BackupSettings"),
    ));
    save["description"] = json!(
        "仅系统管理员的个人空间登录会话可以访问。指定 section 可单独保存存储或调度配置，省略 section 则保存整份配置。使用 storage 分区切换到本地存储时保留已配置的 S3 凭据。"
    );
    paths["/system/backup/settings"]["post"] = save;
    paths["/system/backup/test"]["post"] = admin(Access::AdminWrite.operation(
        "testSystemBackupStorage",
        "测试 S3 备份存储的访问权限",
        &[],
        Some(object(&["s3"], json!({"s3":reference("BackupS3Input")}))),
        reference("Ok"),
    ));
    paths["/system/backup/records"]["post"] = success(
        admin(Access::AdminWrite.operation(
            "createSystemBackup",
            "提交手动备份",
            &[],
            Some(json!({"type":"object","additionalProperties":false})),
            reference("BackupJob"),
        )),
        "202",
        "备份任务已受理，状态可从备份记录查询",
    );
    paths["/system/backup/records/{id}"]["delete"] = admin(Access::AdminWrite.operation(
        "deleteSystemBackup",
        "删除指定备份及其文件",
        std::slice::from_ref(&id),
        None,
        reference("Ok"),
    ));
    paths["/system/backup/records/{id}/download"]["get"] = download(&id);
    let mut restore = success(
        admin(Access::AdminWrite.operation(
            "restoreSystemBackup",
            "确认密码后提交备份恢复",
            std::slice::from_ref(&id),
            Some(object(
                &["password"],
                json!({"password":{"type":"string","format":"password","writeOnly":true}}),
            )),
            reference("BackupJob"),
        )),
        "202",
        "恢复任务已受理，状态可从备份记录查询",
    );
    restore["responses"]["429"] = error("密码校验请求过多，请稍后重试");
    paths["/system/backup/records/{id}/restore"]["post"] = restore;
}

fn admin(mut operation: Value) -> Value {
    operation["description"] = json!("仅系统管理员的个人空间登录会话可以访问。");
    operation["responses"]["503"] = error("备份服务暂不可用");
    operation
}

fn download(id: &Value) -> Value {
    let binary = json!({"type":"string","format":"binary"});
    let mut operation = admin(Access::AdminRead.operation(
        "downloadSystemBackup",
        "下载数据库 SQL、数据目录和日志目录的压缩归档",
        std::slice::from_ref(id),
        None,
        binary.clone(),
    ));
    operation["responses"]["200"]["content"] = json!({"application/gzip":{"schema":binary}});
    operation["responses"]["200"]["headers"] = json!({
        "Content-Disposition":{"schema":{"type":"string"}},
        "Content-Length":{"schema":{"type":"integer","minimum":0}},
        "Cache-Control":{"schema":{"type":"string","const":"no-store"}}
    });
    operation
}

fn schemas(schemas: &mut Value) {
    let mut s3_fields = json!({
        "endpoint":{"type":"string","format":"uri"},
        "region":{"type":"string"},
        "bucket":{"type":"string"},
        "prefix":{"type":"string"},
        "access_key_id":{"type":"string"},
        "path_style":{"type":"boolean"}
    });
    let s3_required = [
        "endpoint",
        "region",
        "bucket",
        "prefix",
        "access_key_id",
        "path_style",
    ];
    let mut s3_view = s3_fields.clone();
    s3_view["secret_configured"] = json!({"type":"boolean"});
    let mut s3_view_required = s3_required.to_vec();
    s3_view_required.push("secret_configured");
    schemas["BackupS3Settings"] = object(&s3_view_required, s3_view);
    s3_fields["secret_access_key"] = json!({"type":"string","format":"password","writeOnly":true});
    schemas["BackupS3Input"] = object(&s3_required, s3_fields);

    let storage = json!({"type":"string","enum":["local","s3"]});
    let settings = json!({
        "enabled":{"type":"boolean","default":true},
        "hour":{"type":"integer","minimum":0,"maximum":23,"default":0},
        "minute":{"type":"integer","minimum":0,"maximum":59,"default":0},
        "timezone":{"type":"string","default":"Asia/Shanghai","description":"IANA 时区名"},
        "retention_days":{"type":"integer","minimum":1,"maximum":365,"default":7},
        "storage":{"type":"string","enum":["local","s3"],"default":"local"},
        "s3":{"anyOf":[reference("BackupS3Settings"),{"type":"null"}]}
    });
    let mut required = vec![
        "enabled",
        "hour",
        "minute",
        "timezone",
        "retention_days",
        "storage",
    ];
    let mut input = settings.clone();
    input["s3"] = json!({"anyOf":[reference("BackupS3Input"),{"type":"null"}]});
    settings_input_schemas(schemas, &required, input);
    required.push("s3");
    schemas["BackupSettings"] = object(&required, settings);
    let status = json!({"type":"string","enum":["running","completed","failed"]});
    let optional_error = json!({"type":["string","null"]});
    schemas["BackupRecord"] = object(
        &[
            "id",
            "filename",
            "created_at",
            "size",
            "storage",
            "trigger",
            "status",
        ],
        json!({
            "id":uuid_schema(),"filename":{"type":"string"},
            "created_at":{"type":"integer","minimum":0,"description":"Unix 时间戳，单位为秒"},
            "size":{"type":"integer","minimum":0,"description":"归档字节数"},
            "storage":storage,"trigger":{"type":"string","enum":["manual","scheduled"]},
            "status":status,"error":optional_error
        }),
    );
    schemas["BackupRestore"] = object(
        &["id", "status"],
        json!({"id":uuid_schema(),"status":status,"error":optional_error}),
    );
    schemas["BackupJob"] = object(
        &["id", "status"],
        json!({"id":uuid_schema(),"status":{"type":"string","const":"running"}}),
    );
    schemas["SystemBackup"] = object(
        &["settings", "records", "restore"],
        json!({
            "settings":reference("BackupSettings"),
            "records":array("BackupRecord"),
            "restore":{"anyOf":[reference("BackupRestore"),{"type":"null"}]}
        }),
    );
}

fn settings_input_schemas(schemas: &mut Value, fields: &[&str], input: Value) {
    let mut full = object(fields, input.clone());
    full["additionalProperties"] = json!(false);
    let mut schedule = json!({"section":{"type":"string","const":"schedule"}});
    let mut schedule_required = vec!["section"];
    for &field in fields.iter().filter(|&&field| field != "storage") {
        schedule[field] = input[field].clone();
        schedule_required.push(field);
    }
    let mut schedule = object(&schedule_required, schedule);
    schedule["additionalProperties"] = json!(false);
    let mut storage = object(
        &["section", "storage"],
        json!({"section":{"type":"string","const":"storage"},"storage":input["storage"],"s3":input["s3"]}),
    );
    storage["additionalProperties"] = json!(false);
    schemas["BackupSettingsInput"] = json!({"oneOf":[full, schedule, storage]});
}
