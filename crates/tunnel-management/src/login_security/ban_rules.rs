//! 查询和修改登录入口的 IP、网段及 GeoX 封禁规则。

use super::{admin, finish_mutation, mutation_permit, page_response, unavailable};
use crate::{
    Api, ApiError, ClientIp, LoginIpBans,
    login_ip_bans::{BanRuleChange, RuleConflict},
};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, put},
};
use serde::Deserialize;
use serde_json::json;
use std::{net::IpAddr, sync::Arc};
use tunnel_session::State;
use tunnel_storage::{SourceLookup, SourceRule};
use uuid::Uuid;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/ban-rules", get(list).post(create))
        .route("/ban-rules/test", get(test_match))
        .route("/ban-rules/{id}", put(update).delete(remove))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestQuery {
    ip: String,
}

/// 使用已生效的规则快照查询指定地址，保留原有封禁与失败记录。
async fn test_match(
    AppState(state): AppState<Arc<State>>,
    Extension(bans): Extension<LoginIpBans>,
    headers: HeaderMap,
    Query(query): Query<TestQuery>,
) -> Api {
    admin(&state, &headers, false).await?;
    let ip = query
        .ip
        .trim()
        .parse::<IpAddr>()
        .map_err(|_| {
            ApiError(
                StatusCode::BAD_REQUEST,
                "请输入一个有效的 IPv4 或 IPv6 地址",
            )
        })?
        .to_canonical();
    Ok(Json(json!({"ip":ip, "matches":bans.matching_rules(ip)})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Search {
    keyword: Option<String>,
    page: Option<usize>,
    page_size: Option<usize>,
}

async fn list(
    AppState(state): AppState<Arc<State>>,
    Extension(bans): Extension<LoginIpBans>,
    headers: HeaderMap,
    Query(search): Query<Search>,
) -> Api {
    admin(&state, &headers, false).await?;
    let page = search.page.unwrap_or(1);
    let size = crate::list_page_size(search.page_size);
    let keyword = search.keyword.as_deref().unwrap_or_default().trim();
    if page == 0 || !(1..=100).contains(&size) || keyword.len() > 256 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "封禁规则分页条件无效"));
    }
    let offset = (page - 1).saturating_mul(size);
    let keyword = SourceRule::parse(keyword)
        .map(|source| source.to_string())
        .unwrap_or_else(|_| keyword.to_owned());
    let (items, total) = bans.rules(&keyword.to_ascii_lowercase(), offset, size);
    page_response(items, total, page, size)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    source: String,
    duration_seconds: Option<u64>,
    #[serde(default)]
    permanent: bool,
}

impl Input {
    fn validate(&self, client: ClientIp) -> Result<(SourceRule, Option<u64>), ApiError> {
        let source = SourceRule::parse(&self.source).map_err(|_| {
            ApiError(
                StatusCode::BAD_REQUEST,
                "请输入有效的 IP、CIDR、GEOIP 或 IP-ASN 规则",
            )
        })?;
        if SourceLookup::new(client.0).matches(&source) {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "该规则会封禁当前访问地址",
            ));
        }
        let maximum = 253_402_300_799_u64.saturating_sub(tunnel_pki::now().max(0) as u64);
        let duration = match (self.permanent, self.duration_seconds) {
            (true, None) => None,
            (false, Some(seconds)) if (1..=maximum).contains(&seconds) => Some(seconds),
            _ => {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "请指定有效的封禁时长或选择永久封禁",
                ));
            }
        };
        Ok((source, duration))
    }
}

async fn create(
    AppState(state): AppState<Arc<State>>,
    Extension(bans): Extension<LoginIpBans>,
    Extension(client): Extension<ClientIp>,
    headers: HeaderMap,
    Json(input): Json<Input>,
) -> Api {
    save(state, bans, client, headers, None, input).await
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    Extension(bans): Extension<LoginIpBans>,
    Extension(client): Extension<ClientIp>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<Input>,
) -> Api {
    save(state, bans, client, headers, Some(id), input).await
}

async fn save(
    state: Arc<State>,
    bans: LoginIpBans,
    client: ClientIp,
    headers: HeaderMap,
    id: Option<Uuid>,
    input: Input,
) -> Api {
    let actor = admin(&state, &headers, true).await?;
    let (source, duration) = input.validate(client)?;
    finish_mutation(mutation_permit(&state)?, async move {
        let rule = bans
            .change_rule(BanRuleChange::Save {
                id,
                source,
                duration,
            })
            .await
            .map_err(rule_error)?
            .ok_or(ApiError(StatusCode::NOT_FOUND, "封禁规则不存在或已过期"))?;
        state.history.operation(
            &actor.username,
            &rule.source,
            "lock",
            "login_security_ban_rule",
        );
        Ok(Json(json!(rule)))
    })
    .await
}

async fn remove(
    AppState(state): AppState<Arc<State>>,
    Extension(bans): Extension<LoginIpBans>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Api {
    let actor = admin(&state, &headers, true).await?;
    finish_mutation(mutation_permit(&state)?, async move {
        if let Some(rule) = bans
            .change_rule(BanRuleChange::Remove(id))
            .await
            .map_err(rule_error)?
        {
            state.history.operation(
                &actor.username,
                &rule.source,
                "release",
                "login_security_ban_rule",
            );
        }
        Ok(Json(json!({"ok":true})))
    })
    .await
}

fn rule_error(error: anyhow::Error) -> ApiError {
    match error.downcast_ref::<RuleConflict>() {
        Some(RuleConflict::Duplicate) => ApiError(StatusCode::CONFLICT, "该来源已有封禁规则"),
        Some(RuleConflict::Capacity) => {
            ApiError(StatusCode::CONFLICT, "封禁规则数量已满，请先移除无用规则")
        }
        None => unavailable(error),
    }
}
