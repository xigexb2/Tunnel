//! 集中校验访问者业务转发与 XTCP 协调使用的映射授权。

use anyhow::Result;
use std::net::SocketAddr;

pub(crate) mod security;
use tunnel_protocol::{Kind, PrivateKind, Request, managed_visitors};
use tunnel_session::{ActiveLinkKind, ActiveLinkMetadata, State, VisitorLife};
use tunnel_storage::{Client, Mapping, SecurityProtocol};
use uuid::Uuid;

pub(super) struct VisitRequest {
    pub(super) kind: managed_visitors::Kind,
    pub(super) grant: Uuid,
    pub(super) peer: Option<SocketAddr>,
}

pub(super) struct VisitAuthorization {
    pub(super) mapping: Mapping,
    pub(super) owner: String,
    pub(super) grant_expiry: Option<i64>,
    pub(super) managed_life: VisitorLife,
    pub(super) security_rule: Option<String>,
}

impl VisitRequest {
    pub(super) fn from_wire(request: Request) -> Option<Self> {
        let (kind, grant, peer) = match request {
            Request::VisitManaged { kind, grant } => (kind, grant, None),
            Request::VisitManagedSource { kind, grant, peer } => (kind, grant, Some(peer)),
            _ => return None,
        };
        Some(Self { kind, grant, peer })
    }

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
    (device, certificate): (&Client, &str),
    path: &str,
    request: &VisitRequest,
    source: SocketAddr,
    local_port: u16,
) -> Result<Result<VisitAuthorization, &'static str>> {
    const DENIED: &str = "映射不存在、已停用或未授权";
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
    let policy = state.db.route_access(&owner, path).await?;
    let decision = policy
        .as_ref()
        .map(|access| access.inspect_for(source.ip(), Some(request.protocol()), Some(local_port)));
    let (allowed, rule) = security::record(
        decision.as_ref(),
        source,
        request.protocol(),
        local_port,
        &mapping.label,
        &device.label,
    );
    if !allowed {
        let kind = match request.kind {
            managed_visitors::Kind::Tcp => ActiveLinkKind::NativeTcp,
            managed_visitors::Kind::Udp => ActiveLinkKind::NativeUdp,
            managed_visitors::Kind::Stcp => ActiveLinkKind::Stcp,
            managed_visitors::Kind::Sudp => ActiveLinkKind::Sudp,
            managed_visitors::Kind::Xtcp => ActiveLinkKind::XtcpRelay,
        };
        state.active_links.record_blocked(
            ActiveLinkMetadata {
                owner: owner.clone(),
                path: path.to_owned(),
                kind,
                transport: None,
                peer: Some(source),
                provider: Some(mapping.provider.clone()),
                visitor: Some(device.id.clone()),
                target: Some(mapping.target.clone()),
                security_rule: None,
                public_route: false,
                endpoint_id: None,
                endpoint_path: None,
                can_limit: true,
            },
            rule.map(|index| format!("index:{index}")),
        );
        return Ok(Err("来源地址不在安全组允许范围内"));
    }
    Ok(Ok(VisitAuthorization {
        mapping,
        owner,
        grant_expiry,
        managed_life,
        security_rule: rule.map(|index| format!("index:{index}")),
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
