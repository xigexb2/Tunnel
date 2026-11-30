//! 管理操作关闭映射后的有界扩展通知。

use super::{Chain, HookFailure, HookRoute, ServerHooks, changes::Rewrite, exchange};
use hyper::body::Bytes;
use serde::Serialize;
use std::sync::Arc;
use tokio::time::{Instant, timeout};
use tunnel_session::State;
use uuid::Uuid;

const EVENT: &str = "close_proxy";
const PATH: &str = "/api/v1/hooks/close-proxy";
const AUDIT: &str = "close_proxy_hook";

/// 已完成的管理端停用或删除操作。
#[derive(Clone, Copy)]
pub enum CloseMapping {
    Disable,
    Delete,
    DisableInPlan,
    DisablePublicRoute,
    DeletePublicRoute,
}

impl CloseMapping {
    fn action(self) -> &'static str {
        match self {
            Self::Disable | Self::DisableInPlan | Self::DisablePublicRoute => "disable",
            Self::Delete | Self::DeletePublicRoute => "delete",
        }
    }

    fn source(self) -> &'static str {
        match self {
            Self::Disable | Self::Delete => "mapping",
            Self::DisableInPlan => "mapping_plan",
            Self::DisablePublicRoute | Self::DeletePublicRoute => "public_route",
        }
    }
}

#[derive(Serialize)]
struct CloseRequest<'a> {
    version: u8,
    event: &'static str,
    request_id: Uuid,
    operation_id: Uuid,
    origin: &'static str,
    source: &'static str,
    action: &'static str,
    owner: &'a str,
    route: HookRoute<'a>,
}

impl ServerHooks {
    /// 扩展接收方使用持久操作标识去重，HTTP 请求结束后仍按时限尝试通知。
    pub fn notify_mapping_closed(
        &self,
        state: &Arc<State>,
        owner: &str,
        route: HookRoute<'_>,
        operation_id: Option<Uuid>,
        change: CloseMapping,
    ) {
        let Some(chain) = self.routes.close.0.as_ref() else {
            return;
        };
        let Some(operation_id) = operation_id else {
            state
                .history
                .operation(owner, route.path, AUDIT, "operation_missing");
            return;
        };
        // 先取得席位再启动任务，避免慢扩展堆积待派送任务。
        let Ok(permit) = Arc::clone(&chain.slots).try_acquire_owned() else {
            state
                .history
                .operation(owner, route.path, AUDIT, HookFailure::Busy.reason());
            return;
        };
        let request = CloseRequest {
            version: 1,
            event: EVENT,
            request_id: operation_id,
            operation_id,
            origin: "web",
            source: change.source(),
            action: change.action(),
            owner,
            route,
        };
        let Ok(raw) = serde_json::to_vec(&request) else {
            state
                .history
                .operation(owner, route.path, AUDIT, HookFailure::Unavailable.reason());
            return;
        };
        let chain = Arc::clone(chain);
        let state = Arc::clone(state);
        let owner = owner.to_owned();
        let path = route.path.to_owned();
        tokio::spawn(async move {
            let _permit = permit;
            let result = send(&chain, Bytes::from(raw), operation_id).await;
            let outcome = result.map_or_else(HookFailure::reason, |()| "delivered");
            state.history.operation(&owner, &path, AUDIT, outcome);
        });
    }
}

async fn send(chain: &Chain, body: Bytes, operation_id: Uuid) -> Result<(), HookFailure> {
    let deadline = Instant::now() + chain.deadline;
    let mut failure = None;
    for (index, &endpoint) in chain.endpoints.iter().enumerate() {
        // 为后续插件保留时间。单插件拒绝、错误或超时仍继续按序派送。
        let left = (chain.endpoints.len() - index) as u32;
        let budget = deadline.saturating_duration_since(Instant::now()) / left;
        let result = timeout(
            budget,
            exchange(endpoint, PATH, body.clone(), Rewrite::None),
        )
        .await
        .unwrap_or(Err(HookFailure::Timeout));
        if let Err(error) = result {
            tracing::debug!(
                %operation_id,
                endpoint_index = index,
                reason = error.reason(),
                "映射关闭通知派送未确认"
            );
            failure.get_or_insert(error);
        }
    }
    failure.map_or(Ok(()), Err)
}
