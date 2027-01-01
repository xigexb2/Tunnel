//! 规则修改使用版本校验并验证事件范围和资源归属

use super::*;
use tunnel_storage::notifications::{AlertRule, RulePolicy};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    name: String,
    event_type: String,
    severity: String,
    resource: Option<String>,
    channel_ids: Vec<String>,
    enabled: bool,
    fire_after_secs: i64,
    recover_after_secs: i64,
    mute_until: i64,
    policy: Option<RulePolicy>,
    revision: Option<i64>,
}

pub(super) async fn list(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let rows = state
        .db
        .alert_rules(&account.username)
        .await
        .map_err(store_error)?;
    Ok(Json(
        json!({ "rules": rows.iter().map(summary).collect::<Vec<_>>() }),
    ))
}

pub(super) async fn get_one(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let rule = required(&state, &account.username, &id).await?;
    Ok(Json(summary(&rule)))
}

pub(super) async fn create(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(change): Json<Change>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let _guard = state.mapping_gate.read().await;
    validate_change(&state, &account, &change).await?;
    let rule = updated(
        &state,
        account.username,
        Uuid::new_v4().to_string(),
        1,
        change,
    )
    .await?;
    state
        .db
        .create_alert_rule(&rule)
        .await
        .map_err(store_error)?;
    Ok((StatusCode::CREATED, Json(summary(&rule))))
}

pub(super) async fn update(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(mut change): Json<Change>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let _guard = state.mapping_gate.read().await;
    let previous = required(&state, &account.username, &id).await?;
    if change.policy.is_none() && previous.event_type == change.event_type {
        change.policy = Some(previous.policy);
    }
    validate_change(&state, &account, &change).await?;
    let revision = change
        .revision
        .ok_or_else(|| bad_request("需提供规则版本"))?;
    let mut rule = updated(&state, account.username, id, revision, change).await?;
    if !state
        .db
        .update_alert_rule(&rule)
        .await
        .map_err(store_error)?
    {
        return Err(store_error(NotificationStoreError::Conflict.into()));
    }
    rule.revision += 1;
    Ok(Json(summary(&rule)))
}

pub(super) async fn delete(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(version): Query<Revision>,
) -> Result<StatusCode, ApiError> {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    required(&state, &account.username, &id).await?;
    if !state
        .db
        .delete_alert_rule(&account.username, &id, version.revision)
        .await
        .map_err(store_error)?
    {
        return Err(store_error(NotificationStoreError::Conflict.into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn required(state: &State, owner: &str, id: &str) -> Result<AlertRule, ApiError> {
    validate_id(id)?;
    state
        .db
        .alert_rule(owner, id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| store_error(NotificationStoreError::NotFound.into()))
}

async fn validate_change(
    state: &State,
    account: &tunnel_storage::Account,
    change: &Change,
) -> Result<(), ApiError> {
    if let Some(policy) = &change.policy {
        policy.validate(&change.event_type).map_err(store_error)?;
    }
    validate_scope(
        state,
        account,
        &change.event_type,
        change.resource.as_deref(),
    )
    .await
}

pub(super) async fn validate_scope(
    state: &State,
    account: &tunnel_storage::Account,
    event_type: &str,
    resource: Option<&str>,
) -> Result<(), ApiError> {
    match event_type {
        event
            if matches!(event, "device_offline" | "certificate_expiry")
                || RulePolicy::is_client_metric(event) =>
        {
            if let Some(id) = resource {
                validate_id(id)?;
                let devices = state
                    .db
                    .notification_devices(&account.username, Some(id), None, 1)
                    .await
                    .map_err(store_error)?;
                if devices.is_empty() {
                    return Err(bad_request("设备不存在或不属于当前账号"));
                }
            }
        }
        event
            if matches!(
                event,
                "endpoint_offline"
                    | "endpoint_heartbeat_timeout"
                    | "endpoint_certificate_expiry"
                    | "endpoint_ingress_apply_failed"
                    | "endpoint_ingress_lease_expired"
                    | "endpoint_waf_blocked"
                    | "endpoint_security_blocked"
                    | "endpoint_direct_fallback"
            ) =>
        {
            if !tunnel_authorization::allows(
                &account.role,
                account.must_change,
                Permission::Accounts,
            ) {
                return Err(ApiError(
                    StatusCode::FORBIDDEN,
                    "当前角色不能配置 Endpoint 告警",
                ));
            }
            if let Some(id) = resource {
                validate_id(id)?;
                let exists = state
                    .db
                    .endpoint_nodes()
                    .await
                    .map_err(store_error)?
                    .into_iter()
                    .any(|endpoint| endpoint.id == id);
                if !exists {
                    return Err(bad_request("Endpoint 不存在"));
                }
            }
        }
        "public_domain_certificate_expiry" => {
            if let Some(id) = resource {
                let domains = state
                    .db
                    .public_domains(Some(&account.username))
                    .await
                    .map_err(store_error)?;
                if !domains.into_iter().any(|domain| {
                    domain
                        .certificate
                        .is_some_and(|certificate| certificate.resource_id == id)
                }) {
                    return Err(bad_request("域名证书不存在或不属于当前账号"));
                }
            }
        }
        "mapping_apply_failed" | "native_target_unhealthy" => {
            if let Some(path) = resource {
                tunnel_protocol::validate_path(path).map_err(|_| bad_request("映射路径无效"))?;
                let row = state
                    .db
                    .mapping(&account.username, path)
                    .await
                    .map_err(store_error)?;
                if row.is_none_or(|row| row.port.is_none()) {
                    return Err(bad_request("原生映射不存在或不属于当前账号"));
                }
            }
        }
        "public_target_unhealthy" => {
            if let Some(id) = resource {
                validate_id(id)?;
                if state
                    .db
                    .public_route(&account.username, id)
                    .await
                    .map_err(store_error)?
                    .is_none()
                {
                    return Err(bad_request("业务路由不存在或不属于当前账号"));
                }
            }
        }
        "p2p_fallback" => {
            if let Some(path) = resource {
                tunnel_protocol::validate_path(path).map_err(|_| bad_request("映射路径无效"))?;
                let row = state
                    .db
                    .mapping(&account.username, path)
                    .await
                    .map_err(store_error)?;
                if row.is_none_or(|row| row.kind != "xtcp") {
                    return Err(bad_request("XTCP 映射不存在或不属于当前账号"));
                }
            }
        }
        "route_quota_threshold" => {
            if let Some(path) = resource {
                tunnel_protocol::validate_path(path).map_err(|_| bad_request("映射路径无效"))?;
                if state
                    .db
                    .mapping(&account.username, path)
                    .await
                    .map_err(store_error)?
                    .is_none()
                {
                    return Err(bad_request("映射不存在或不属于当前账号"));
                }
            }
        }
        "job_failed" => {
            if !tunnel_authorization::allows(
                &account.role,
                account.must_change,
                Permission::Accounts,
            ) {
                return Err(ApiError(
                    StatusCode::FORBIDDEN,
                    "当前角色不能配置全局任务告警",
                ));
            }
            if let Some(id) = resource
                && state.db.job(id).await.map_err(store_error)?.is_none()
            {
                return Err(bad_request("指定任务不存在"));
            }
        }
        event
            if RulePolicy::is_runtime_event(event)
                || matches!(
                    event,
                    "gateway_certificate_expiry"
                        | "gateway_rotation_failed"
                        | "flow_collection_delayed"
                ) =>
        {
            if !tunnel_authorization::allows(
                &account.role,
                account.must_change,
                Permission::Accounts,
            ) {
                return Err(ApiError(StatusCode::FORBIDDEN, "当前角色不能配置网关告警"));
            }
            if resource.is_some_and(|id| id != "gateway") {
                return Err(bad_request("网关告警资源须为 gateway"));
            }
        }
        "database_unavailable" => {
            if !tunnel_authorization::allows(
                &account.role,
                account.must_change,
                Permission::Accounts,
            ) {
                return Err(ApiError(
                    StatusCode::FORBIDDEN,
                    "当前角色不能配置数据库告警",
                ));
            }
            if resource.is_some_and(|id| id != "database") {
                return Err(bad_request("数据库告警资源须为 database"));
            }
        }
        _ => return Err(bad_request("当前版本未接入该告警事件")),
    }
    Ok(())
}

async fn updated(
    state: &State,
    owner: String,
    id: String,
    revision: i64,
    change: Change,
) -> Result<AlertRule, ApiError> {
    let resource_name = match change.resource.as_deref() {
        Some(resource) => Some(
            state
                .db
                .notification_resource_name(&owner, &change.event_type, resource)
                .await
                .map_err(store_error)?,
        ),
        None => None,
    };
    let mut policy = change.policy.unwrap_or_default();
    if change.event_type == "public_domain_certificate_expiry" {
        policy.certificate_expiry_days = Some(policy.certificate_warning_days());
    }
    Ok(AlertRule {
        owner,
        id,
        revision,
        name: change.name.trim().into(),
        event_type: change.event_type,
        severity: change.severity,
        resource: change.resource,
        resource_name,
        channel_ids: change.channel_ids,
        enabled: i64::from(change.enabled),
        fire_after_secs: change.fire_after_secs,
        recover_after_secs: change.recover_after_secs,
        mute_until: change.mute_until,
        policy,
    })
}

fn summary(rule: &AlertRule) -> Value {
    json!({
        "id": rule.id, "name": rule.name, "event_type": rule.event_type, "severity": rule.severity,
        "resource": rule.resource, "resource_name":rule.resource_name, "channel_ids": rule.channel_ids, "enabled": rule.enabled == 1,
        "fire_after_secs": rule.fire_after_secs, "recover_after_secs": rule.recover_after_secs,
        "mute_until": rule.mute_until, "revision": rule.revision, "policy": &rule.policy,
    })
}
