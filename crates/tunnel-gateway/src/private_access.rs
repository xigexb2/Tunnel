//! 集中校验 WSS 访问与 XTCP 协调使用的映射授权。

use anyhow::Result;
use std::net::IpAddr;
use tunnel_protocol::{Kind, PrivateKind};
use tunnel_session::State;
use tunnel_storage::{self as store, Device, Mapping, SecurityProtocol};

pub(super) enum VisitRequest {
    Public(Kind),
    Private { kind: PrivateKind, secret: String },
}

pub(super) struct VisitAuthorization {
    pub(super) mapping: Mapping,
    pub(super) owner: String,
    pub(super) grant_expiry: Option<i64>,
}

impl VisitRequest {
    pub(super) const fn transport(&self) -> Kind {
        match self {
            Self::Public(kind) => *kind,
            Self::Private { kind, .. } => kind.transport(),
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Public(kind) => kind.name(),
            Self::Private { kind, .. } => kind.name(),
        }
    }
}

/// 调用方持有映射读锁，并在释放前订阅映射及授权撤销。
pub(super) async fn authorize_visit(
    state: &State,
    device: &Device,
    path: &str,
    request: &VisitRequest,
    source: IpAddr,
    local_port: u16,
) -> Result<Result<VisitAuthorization, &'static str>> {
    const DENIED: &str = "映射不存在、已停用或未授权";
    if device.role != "visitor" {
        return Ok(Err(DENIED));
    }
    let Some((mapping, owner, grant_expiry)) = state
        .db
        .find_mapping(path, &device.id, request.name(), tunnel_pki::now())
        .await?
    else {
        return Ok(Err(DENIED));
    };
    if let VisitRequest::Private { secret, .. } = request
        && !store::authorize_private(&state.db, &owner, path, secret).await?
    {
        return Ok(Err(DENIED));
    }
    if state
        .db
        .route_access(&owner, path)
        .await?
        .is_some_and(|access| {
            let protocol = match request {
                VisitRequest::Public(kind) => SecurityProtocol::from(*kind),
                VisitRequest::Private { kind, .. } => SecurityProtocol::from(*kind),
            };
            !access.allows_for(source, Some(protocol), Some(local_port))
        })
    {
        return Ok(Err("来源地址不在安全组允许范围内"));
    }
    Ok(Ok(VisitAuthorization {
        mapping,
        owner,
        grant_expiry,
    }))
}

/// 在建立工作连接期间与传输期间均遵守授权到期时间
pub(super) async fn grant_deadline(expires: Option<i64>) {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    if let Some(seconds) = expires.and_then(|value| u64::try_from(value).ok()) {
        let remaining = (UNIX_EPOCH + Duration::from_secs(seconds))
            .duration_since(SystemTime::now())
            .unwrap_or_default();
        tokio::time::sleep(remaining).await;
    } else {
        std::future::pending::<()>().await;
    }
}
