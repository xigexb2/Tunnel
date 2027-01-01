//! 安全组规则、影响确认和绑定变更契约。

use super::{Access, array, nullable, object, parameter, path_uuid, reference, uuid_schema};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let id = path_uuid("id");
    let binding_path = parameter(
        "path",
        "path",
        true,
        json!({"type":"string","description":"映射标识去除首个斜杠后，对整个路径参数编码"}),
    );
    let port = json!({"type":"integer","minimum":1,"maximum":65535});
    let impact = reference("SecurityImpact");
    let group = reference("SecurityGroup");
    let binding = object(
        &["bindings"],
        json!({"bindings":{"type":"array","maxItems":256,"items":reference("SecurityBindingInput")}}),
    );
    let paths = &mut document["paths"];
    paths["/security-groups"] = json!({
        "get":Access::Read.operation("listSecurityGroups", "读取安全组及入口绑定", &[], None, object(
            &["groups","bindings","client_bindings","endpoint_bindings"], json!({"groups":array("SecurityGroup"),"bindings":array("SecurityBinding"),"client_bindings":array("ClientSecurityBinding"),"endpoint_bindings":array("EndpointSecurityBinding")})
        )),
        "post":Access::Write.operation("createSecurityGroup", "创建安全组", &[], Some(reference("SecurityGroupInput")), group)
    });
    paths["/security-groups/{id}"] = json!({
        "put":with_conflict(Access::Write.operation("updateSecurityGroup", "按版本更新安全组", std::slice::from_ref(&id), Some(reference("SecurityGroupUpdate")), flag("updated"))),
        "delete":with_conflict(Access::Write.operation("deleteSecurityGroup", "删除无绑定的安全组", std::slice::from_ref(&id), None, flag("deleted")))
    });
    paths["/security-groups/{id}/preview"] = json!({
        "get":Access::Read.operation("previewSecurityGroup", "验证来源和业务端口命中的安全组规则", &[
            id.clone(), parameter("ip","query",true,json!({"type":"string","description":"IPv4 或 IPv6 地址"})),
            parameter("protocol","query",false,reference("SecurityProtocol")), parameter("local_port","query",false,port.clone())
        ], None, object(&["action","rule_index","matched_rule","group_enabled"], json!({"action":reference("SecurityAction"),
            "rule_index":nullable("integer"),"matched_rule":{"anyOf":[reference("SecurityRule"),{"type":"null"}]},
            "group_enabled":{"type":"boolean"}})))
    });
    paths["/security-groups/{id}/impact"] = json!({
        "get":Access::Read.operation("securityGroupImpact", "查询安全组当前影响范围", std::slice::from_ref(&id), None, impact)
    });
    paths["/security-groups/{id}/disable"] = json!({
        "post":with_conflict(Access::Write.operation("disableSecurityGroup", "按影响版本停用安全组并请求撤权", std::slice::from_ref(&id), Some(object(
            &["revision"], json!({"revision":{"type":"string"}})
        )), object(&["disabled","paths","revocation_requested"], json!({
            "disabled":{"type":"boolean"},"paths":{"type":"array","items":{"type":"string"}},"revocation_requested":{"type":"boolean"}
        }))))
    });
    paths["/security-groups/{id}/enable"] = json!({
        "post":with_conflict(Access::Write.operation("enableSecurityGroup", "按影响版本启用安全组并刷新入口", std::slice::from_ref(&id), Some(object(
            &["revision"], json!({"revision":{"type":"string"}})
        )), object(&["enabled","paths"], json!({
            "enabled":{"type":"boolean"},"paths":{"type":"array","items":{"type":"string"}}
        }))))
    });
    paths["/security-groups/{id}/replace"] = json!({
        "post":with_conflict(Access::Write.operation("replaceSecurityGroupBindings", "按确认版本一次更换安全组的全部入口", std::slice::from_ref(&id), Some(object(
            &["source_revision","target_id","target_revision"], json!({
                "source_revision":{"type":"string","minLength":43,"maxLength":43},
                "target_id":uuid_schema(),"target_revision":{"type":"string","minLength":43,"maxLength":43}
            })
        )), object(&["group_id","paths","revocation_requested"], json!({
            "group_id":uuid_schema(),"paths":{"type":"array","items":{"type":"string"}},"revocation_requested":{"type":"boolean"}
        }))))
    });
    paths["/security-bindings/{path}"] = json!({"put":Access::Write.operation("bindMappingSecurityGroups", "批量变更映射安全组绑定", &[binding_path], Some(binding.clone()), object(&["path","bindings"], json!({"path":{"type":"string"},"bindings":{"type":"array","items":reference("SecurityBinding")}})))});
    paths["/clients/{id}/security-group"] = json!({"put":Access::Write.operation("bindClientSecurityGroups", "批量变更客户端安全组绑定", &[id.clone()], Some(binding.clone()), object(&["client_id","bindings"], json!({"client_id":uuid_schema(),"bindings":{"type":"array","items":reference("ClientSecurityBinding")}})))});
    paths["/endpoints/{id}/security-group"] = json!({"put":Access::Write.operation("bindEndpointSecurityGroups", "批量变更 Endpoint 安全组绑定", &[id.clone()], Some(binding.clone()), object(&["endpoint_id","bindings"], json!({"endpoint_id":uuid_schema(),"bindings":{"type":"array","items":reference("EndpointSecurityBinding")}})))});
    paths["/public-routes/{id}/security-group"] = json!({"put":Access::Write.operation("bindPublicSecurityGroups", "批量变更公网路由安全组绑定", &[id], Some(binding.clone()), object(&["bindings"], json!({"bindings":{"type":"array","items":reference("SecurityBinding")}})))});
    let schemas = &mut document["components"]["schemas"];
    schemas["SecurityAction"] = json!({"type":"string","enum":["allow","deny"]});
    schemas["SecurityProtocol"] =
        json!({"type":"string","enum":["tcp","udp","http","https","tcpmux","stcp","sudp","xtcp"]});
    schemas["SecurityRule"] = object(
        &["cidr", "priority", "action", "enabled"],
        json!({
            "cidr":{"type":"string","maxLength":64,"description":"源 IP、CIDR、GEOIP 地区或 IP-ASN 规则。保留原字段名。","examples":["192.0.2.0/24","GEOIP,CN","GEOIP,!CN","IP-ASN,13335"]},"priority":{"type":"integer","minimum":0,"maximum":65535},"action":reference("SecurityAction"),
            "enabled":{"type":"boolean"},"protocol":reference("SecurityProtocol"),"port_start":port,"port_end":port,"remark":{"type":"string"}
        }),
    );
    schemas["SecurityGroupInput"] = object(
        &["name", "enabled", "global_enabled", "default_action"],
        json!({
            "name":{"type":"string"},"description":{"type":"string"},"enabled":{"type":"boolean"},
            "global_enabled":{"type":"boolean","description":"是否参加全局安全组策略链"},
            "global_order":{"type":"integer","minimum":0,"maximum":2147483647,"default":10,"description":"安全组顺序，数值越小越先执行。每个层面按各自顺序检查，任意拒绝都会拦截"},
            "global_forced":{"type":"boolean","description":"强制应用到所有系统入口、客户端和穿透业务"},
            "default_action":reference("SecurityAction"),"rules":{"type":"array","maxItems":128,"items":reference("SecurityRule")}
        }),
    );
    schemas["SecurityGroupUpdate"] = json!({"allOf":[reference("SecurityGroupInput"),object(&[],json!({
        "expected_revision":nullable("string"),"previous_enabled":nullable("boolean")
    }))]});
    schemas["SecurityGroup"] = json!({"allOf":[reference("SecurityGroupInput"),object(&["id","revision"], json!({"id":uuid_schema(),"revision":{"type":"string"}}))]});
    schemas["SecurityImpact"] = object(
        &["paths", "clients", "endpoints", "revision"],
        json!({"paths":{"type":"array","items":{"type":"string"}},"clients":{"type":"array","items":uuid_schema()},"endpoints":{"type":"array","items":uuid_schema()},"revision":{"type":"string"}}),
    );
    schemas["SecurityBindingInput"] = object(
        &["group_id", "bind_order"],
        json!({
            "group_id":uuid_schema(),"bind_order":{"type":"integer","minimum":0,"maximum":2147483647},
            "previous_group_revision":nullable("string"),"group_revision":nullable("string")
        }),
    );
    schemas["SecurityBinding"] = object(
        &["path", "group_id"],
        json!({"path":{"type":"string"},"group_id":uuid_schema(),"bind_order":{"type":"integer","minimum":0}}),
    );
    schemas["ClientSecurityBinding"] = object(
        &["client_id", "group_id"],
        json!({"client_id":uuid_schema(),"group_id":uuid_schema(),"bind_order":{"type":"integer","minimum":0}}),
    );
    schemas["EndpointSecurityBinding"] = object(
        &["endpoint_id", "group_id"],
        json!({"endpoint_id":uuid_schema(),"group_id":uuid_schema(),"bind_order":{"type":"integer","minimum":0}}),
    );
}

fn flag(field: &str) -> Value {
    object(&[field], json!({(field):{"type":"boolean"}}))
}

fn with_conflict(mut operation: Value) -> Value {
    operation["responses"]["409"] = json!({"description":"关联入口或安全组已经变化","content":{"application/json":{"schema":{
        "allOf":[reference("Error"),reference("SecurityImpact")]
    }}}});
    operation
}
