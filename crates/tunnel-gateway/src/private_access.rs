//! 集中校验 WSS 访问与 XTCP 协调使用的映射授权。

use anyhow::Result;
use std::net::IpAddr;
use tunnel_protocol::{Kind, PrivateKind, managed_visitors};
use tunnel_session::{State, VisitorLife};
use tunnel_storage::{Device, Mapping, SecurityProtocol};
use uuid::Uuid;

pub(super) struct VisitRequest {
    pub(super) kind: managed_visitors::Kind,
    pub(super) grant: Uuid,
}

pub(super) struct VisitAuthorization {
    pub(super) mapping: Mapping,
    pub(super) owner: String,
    pub(super) grant_expiry: Option<i64>,
    pub(super) managed_life: VisitorLife,
}

impl VisitRequest {
    pub(super) const fn transport(&self) -> Kind {
        use managed_visitors::Kind::{Stcp, Sudp, Tcp, Udp, Xtcp};
        match self.kind {
            Tcp | Stcp | Xtcp => Kind::Tcp,
            Udp | Sudp => Kind::Udp,
        }
    }

    fn name(&self) -> &'static str {
        match self.kind {
            managed_visitors::Kind::Tcp => "tcp",
            managed_visitors::Kind::Udp => "udp",
            managed_visitors::Kind::Stcp => "stcp",
            managed_visitors::Kind::Sudp => "sudp",
            managed_visitors::Kind::Xtcp => "xtcp",
        }
    }

    fn protocol(&self) -> SecurityProtocol {
        use managed_visitors::Kind::{Stcp, Sudp, Tcp, Udp, Xtcp};
        match self.kind {
            Tcp => SecurityProtocol::from(Kind::Tcp),
            Udp => SecurityProtocol::from(Kind::Udp),
            Stcp => SecurityProtocol::from(PrivateKind::Stcp),
            Sudp => SecurityProtocol::from(PrivateKind::Sudp),
            Xtcp => SecurityProtocol::from(PrivateKind::Xtcp),
        }
    }
}

/// 调用方持有映射读锁，并在释放前订阅映射及授权撤销。
pub(super) async fn authorize_visit(
    state: &State,
    (device, certificate): (&Device, &str),
    path: &str,
    request: &VisitRequest,
    source: IpAddr,
    local_port: u16,
) -> Result<Result<VisitAuthorization, &'static str>> {
    const DENIED: &str = "映射不存在、已停用或未授权";
    if device.role != "visitor" {
        return Ok(Err(DENIED));
    }
    let Some(managed_life) = state
        .managed_visit(&device.id, certificate, path, request.kind, request.grant)
        .await
    else {
        return Ok(Err(DENIED));
    };
    let Some((mapping, owner, grant_expiry)) = state
        .db
        .find_mapping(path, &device.id, request.name(), tunnel_pki::now())
        .await?
    else {
        return Ok(Err(DENIED));
    };
    if state
        .db
        .route_access(&owner, path)
        .await?
        .is_some_and(|access| {
            !access.allows_for(source, Some(request.protocol()), Some(local_port))
        })
    {
        return Ok(Err("来源地址不在安全组允许范围内"));
    }
    Ok(Ok(VisitAuthorization {
        mapping,
        owner,
        grant_expiry,
        managed_life,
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
