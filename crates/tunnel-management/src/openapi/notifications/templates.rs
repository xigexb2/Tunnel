//! 渠道模板格式、初始内容及并发版本。

use super::{Access, Value, array, json, object, parameter, path_uuid, reference};
use tunnel_notifications::templates::MAX_EMAIL_MESSAGE_BYTES;

pub(super) fn register(document: &mut Value) {
    let string = |limit| json!({"type":"string","maxLength":limit});
    let phases = json!({"type":"string","enum":["fault","recovery","test"]});
    let text = json!({"title":string(192),"body":string(8192)});
    let revision = json!({"type":["string","null"],"format":"uuid"});
    let edit = json!({"allOf":[reference("NotificationTemplateText"),object(
        &[],json!({"revision":revision})
    )]});
    let row = json!({"allOf":[reference("NotificationTemplateText"),object(
        &["event_type","event_name","phase","customized","built_in","revision","default_content"],
        json!({"event_type":string(40),"event_name":string(96),"phase":phases,"customized":{"type":"boolean"},
            "built_in":{"type":"boolean"},"revision":revision,
            "default_content":{"anyOf":[reference("NotificationTemplateText"),{"type":"null"}]}})
    )]});
    let id = path_uuid("id");
    let keys = [
        id.clone(),
        parameter("event_type", "path", true, string(40)),
        parameter("phase", "path", true, phases),
    ];
    let reset = [
        keys[0].clone(),
        keys[1].clone(),
        keys[2].clone(),
        parameter("revision", "query", true, super::super::uuid_schema()),
    ];
    let kind = parameter("kind", "path", true, reference("NotificationChannelKind"));
    let default_keys = [
        kind.clone(),
        keys[1].clone(),
        keys[2].clone(),
        parameter(
            "X-Xigexb-Request",
            "header",
            true,
            json!({"type":"string","enum":["1"]}),
        ),
    ];
    let paths = &mut document["paths"];
    paths["/notification-templates"] = json!({
        "get":Access::Read.operation("listNotificationTemplateKinds", "列出内置模板的渠道类型和正文格式", &[],None,
            object(&["kinds"],json!({"kinds":array("NotificationTemplateKind")})))
    });
    paths["/notification-templates/{kind}"] = json!({
        "get":Access::Read.operation("listNotificationDefaults", "按渠道类型读取全部默认场景模板", &[kind], None,
            reference("NotificationTemplateCatalog"))
    });
    paths["/notification-templates/{kind}/{event_type}/{phase}/preview"] = json!({
        "post":Access::Read.operation("previewNotificationDefault", "按渠道类型预览模板，使用示例数据且不产生投递", &default_keys,
            Some(reference("NotificationTemplateText")), reference("NotificationTemplatePreview"))
    });
    paths["/notification-channels/{id}/templates"] = json!({
        "get":Access::Read.operation("listChannelTemplates", "列出所属渠道的场景模板、白名单变量和字节限制", &[id], None,
            reference("NotificationTemplateCatalog"))
    });
    paths["/notification-channels/{id}/templates/{event_type}/{phase}"] = json!({
        "put":Access::Write.operation("saveChannelTemplate", "按版本保存渠道场景模板", &keys, Some(edit), reference("NotificationTemplate")),
        "delete":Access::Write.operation("resetChannelTemplate", "按版本恢复渠道场景的初始模板", &reset, None, reference("NotificationTemplate"))
    });
    paths["/notification-channels/{id}/templates/{event_type}/{phase}/preview"] = json!({
        "post":Access::Write.operation("previewChannelTemplate", "渲染当前渠道的模板草稿", &keys,
            Some(reference("NotificationTemplateText")), reference("NotificationTemplatePreview"))
    });
    let schemas = &mut document["components"]["schemas"];
    schemas["NotificationTemplateKind"] = object(
        &["kind", "name", "format"],
        json!({
            "kind":reference("NotificationChannelKind"),"name":{"type":"string"},"format":reference("NotificationTemplateFormat")
        }),
    );
    schemas["NotificationTemplateCatalog"] = object(
        &["kind", "format", "items", "variables", "limits"],
        json!({
            "kind":reference("NotificationChannelKind"),"items":array("NotificationTemplate"),
            "format":reference("NotificationTemplateFormat"),
            "variables":array("NotificationTemplateVariable"),"limits":reference("NotificationTemplateLimits")
        }),
    );
    schemas["NotificationTemplatePreview"] = object(
        &["title", "body", "format"],
        json!({"title":string(192),"body":string(MAX_EMAIL_MESSAGE_BYTES),"format":reference("NotificationTemplateFormat")}),
    );
    schemas["NotificationTemplateText"] = object(&["title", "body"], text);
    schemas["NotificationTemplateFormat"] =
        json!({"type":"string","enum":["markdown","html","json"]});
    schemas["NotificationTemplate"] = row;
    schemas["NotificationTemplateVariable"] = object(
        &["name", "label"],
        json!({"name":{"type":"string"},"label":{"type":"string"}}),
    );
    schemas["NotificationTemplateLimits"] = object(
        &["title_bytes", "body_bytes"],
        json!({"title_bytes":{"type":"integer"},"body_bytes":{"type":"integer"}}),
    );
}
