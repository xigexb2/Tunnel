//! 握手后移交角色匹配的双向 TLS 流和证书指纹

use super::{
    super::{Role, Tls, device_key},
    shared_web::Outer,
};
use anyhow::{Context, Result, ensure};
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpStream, sync::OwnedSemaphorePermit, time::timeout};
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor};
use tunnel_pki as pki;
use tunnel_protocol::{CONTROL, RELAY, control_auth, relay_auth};
use tunnel_transport::{self as wire, Io};

pub(super) struct Secured {
    pub(super) stream: Box<dyn Io>,
    pub(super) fingerprint: String,
    pub(super) native: bool,
    pub(super) relay: bool,
    pub(super) http2: bool,
    pub(super) http1: bool,
    pub(super) compression_policy: bool,
    pub(super) work_revision: bool,
    pub(super) p2p_managed: bool,
    pub(super) device_logs: bool,
    pub(super) mapping_assignment: bool,
    pub(super) xtcp_retry: bool,
    pub(super) control_liveness: bool,
    pub(super) outer_path: Option<String>,
}

pub(super) enum Connection {
    Authenticated(Secured),
    Enrollment(Box<dyn Io>, OwnedSemaphorePermit),
}

pub(super) async fn accept(
    tcp: TcpStream,
    config: &Tls,
    role: &Role,
    handshake_timeout: Duration,
    tcp_keepalive_secs: u16,
    enrollment: &device_key::Limits,
) -> Result<Connection> {
    let signing = config.device_key.clone();
    let config = match role {
        Role::Visit => {
            let mut business = config.authenticated.as_ref().clone();
            business.alpn_protocols = vec![
                wire::http_stream::ALPN.to_vec(),
                wire::http_stream::H1_ALPN.to_vec(),
            ];
            Arc::new(business)
        }
        Role::Control => config.control.clone(),
        Role::Relay => config.authenticated.clone(),
        Role::SharedWeb(_) => config.shared_web.clone(),
    };
    wire::tune_relay_tcp(&tcp, tcp_keepalive_secs);
    let (tls, outer_path, enrollment) = timeout(handshake_timeout, async {
        let (carrier, outer_path) = match role {
            Role::SharedWeb(host) => super::shared_web::accept(tcp, Some(host)).await?,
            Role::Visit => super::shared_web::accept(tcp, None).await?,
            Role::Control => {
                let (carrier, tunneled) = super::native_control::accept_carrier(tcp).await?;
                (carrier, tunneled.then(|| Outer::Ws(CONTROL.to_owned())))
            }
            _ => (Box::new(tcp) as Box<dyn Io>, None),
        };
        if outer_path.is_none() && matches!(role, Role::Control | Role::SharedWeb(_)) {
            let start =
                LazyConfigAcceptor::new(rustls::server::Acceptor::default(), carrier).await?;
            // 仅明确请求签发协议的连接进入专用服务端认证 TLS，其余流量要求客户端证书。
            if start
                .client_hello()
                .alpn()
                .is_some_and(|protocols| protocols.eq([tunnel_protocol::device_key::TLS_ALPN]))
            {
                let permit = enrollment.acquire()?;
                return Ok((start.into_stream(signing).await?, None, Some(permit)));
            }
            return Ok((start.into_stream(config).await?, outer_path, None));
        }
        let tls = TlsAcceptor::from(config).accept(carrier).await?;
        Ok::<_, anyhow::Error>((tls, outer_path, None))
    })
    .await??;
    if let Some(permit) = enrollment {
        return Ok(Connection::Enrollment(Box::new(tls), permit));
    }
    let alpn = tls.get_ref().1.alpn_protocol();
    let control_liveness = alpn == Some(control_auth::LIVENESS_TLS_ALPN);
    let xtcp_retry = control_liveness || alpn == Some(control_auth::XTCP_RETRY_TLS_ALPN);
    let mapping_assignment = xtcp_retry || alpn == Some(control_auth::MAPPING_ASSIGNMENT_TLS_ALPN);
    let device_logs = mapping_assignment || alpn == Some(control_auth::DEVICE_LOG_TLS_ALPN);
    let p2p_managed = device_logs || alpn == Some(control_auth::MANAGED_P2P_TLS_ALPN);
    let work_revision = p2p_managed || alpn == Some(control_auth::REVISION_TLS_ALPN);
    let compression_policy = work_revision || alpn == Some(control_auth::POLICY_TLS_ALPN);
    let native = compression_policy || alpn == Some(control_auth::TLS_ALPN);
    let relay = alpn == Some(relay_auth::TLS_ALPN);
    let http2 = alpn == Some(wire::http_stream::ALPN);
    let http1 = alpn == Some(wire::http_stream::H1_ALPN);
    match &outer_path {
        Some(Outer::Http(_)) => {
            ensure!(http1 || http2, "外层 HTTP 路径要求内层 HTTP/1.1 或 HTTP/2")
        }
        Some(Outer::Ws(path)) if path == CONTROL => {
            ensure!(native, "外层控制路径要求协商控制 TLS 协议")
        }
        Some(Outer::Ws(path)) if path == RELAY => {
            ensure!(relay, "外层中继路径要求协商中继 TLS 协议")
        }
        Some(Outer::Ws(_)) => ensure!(
            !native && !relay && !http2 && !http1,
            "外层业务路径要求内层 WSS"
        ),
        None if matches!(role, Role::SharedWeb(_)) => {
            ensure!(
                !native && !relay,
                "共端口原生协议须绑定已授权的外层 Web 路径"
            );
        }
        None => {}
    }
    let certificate = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .context("缺少客户端证书")?;
    let fingerprint = pki::fingerprint(certificate.as_ref());
    Ok(Connection::Authenticated(Secured {
        stream: Box::new(tls),
        fingerprint,
        native,
        relay,
        http2,
        http1,
        compression_policy,
        work_revision,
        p2p_managed,
        device_logs,
        mapping_assignment,
        xtcp_retry,
        control_liveness,
        outer_path: outer_path.as_ref().map(|outer| outer.path().to_owned()),
    }))
}
