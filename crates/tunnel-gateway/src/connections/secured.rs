//! 握手后移交角色匹配的双向 TLS 流和证书指纹

use super::{
    super::{Role, Tls},
    shared_web::Outer,
};
use anyhow::{Context, Result, ensure};
use std::time::Duration;
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::TlsAcceptor;
use tunnel_pki as pki;
use tunnel_protocol::{CONTROL, RELAY, control_auth, relay_auth, visitor_auth};
use tunnel_transport::{self as wire, Io};

pub(super) struct Secured {
    pub(super) stream: Box<dyn Io>,
    pub(super) fingerprint: String,
    pub(super) native: bool,
    pub(super) relay: bool,
    pub(super) visitor: bool,
    pub(super) http2: bool,
    pub(super) http1: bool,
    pub(super) compression_policy: bool,
    pub(super) work_revision: bool,
    pub(super) p2p_managed: bool,
    pub(super) device_logs: bool,
    pub(super) mapping_assignment: bool,
    pub(super) xtcp_retry: bool,
    pub(super) p2p_link_bandwidth: bool,
    pub(super) ddns: bool,
    pub(super) proxy_protocol_v1: bool,
    pub(super) control_extensions: bool,
    pub(super) control_liveness: bool,
    pub(super) outer_path: Option<String>,
}

pub(super) async fn accept(
    tcp: TcpStream,
    config: &Tls,
    role: &Role,
    handshake_timeout: Duration,
    tcp_keepalive_secs: u16,
) -> Result<Secured> {
    let config = match role {
        Role::Visit => config.visitor.clone(),
        Role::Control => config.control.clone(),
        Role::Relay => config.relay.clone(),
        Role::SharedWeb(_) => config.shared_web.clone(),
    };
    wire::tune_relay_tcp(&tcp, tcp_keepalive_secs);
    let (tls, outer_path) = timeout(handshake_timeout, async {
        let (carrier, outer_path) = match role {
            Role::SharedWeb(host) => super::shared_web::accept(tcp, Some(host)).await?,
            Role::Visit => super::shared_web::accept(tcp, None).await?,
            Role::Control => {
                let (carrier, tunneled) = super::native_control::accept_carrier(tcp).await?;
                (carrier, tunneled.then(|| Outer::Ws(CONTROL.to_owned())))
            }
            Role::Relay => {
                let (carrier, tunneled) = crate::stream_relay::accept_carrier(tcp).await?;
                (carrier, tunneled.then(|| Outer::Ws(RELAY.to_owned())))
            }
        };
        let tls = TlsAcceptor::from(config).accept(carrier).await?;
        Ok::<_, anyhow::Error>((tls, outer_path))
    })
    .await??;
    let alpn = tls.get_ref().1.alpn_protocol();
    let ddns = matches!(
        alpn,
        Some(control_auth::DDNS_PROXY_V1_TLS_ALPN | control_auth::DDNS_TLS_ALPN)
    );
    let proxy_protocol_v1 = matches!(
        alpn,
        Some(control_auth::DDNS_PROXY_V1_TLS_ALPN | control_auth::PROXY_V1_TLS_ALPN,)
    );
    let control_extensions = matches!(
        alpn,
        Some(control_auth::RESOURCES_TLS_ALPN | control_auth::EXTENSIONS_TLS_ALPN)
    ) || ddns
        || proxy_protocol_v1;
    let control_liveness = control_extensions || alpn == Some(control_auth::LIVENESS_TLS_ALPN);
    let p2p_link_bandwidth =
        alpn == Some(control_auth::P2P_LINK_TLS_ALPN) || ddns || proxy_protocol_v1;
    let xtcp_retry =
        control_liveness || p2p_link_bandwidth || alpn == Some(control_auth::XTCP_RETRY_TLS_ALPN);
    let mapping_assignment = xtcp_retry || alpn == Some(control_auth::MAPPING_ASSIGNMENT_TLS_ALPN);
    let device_logs = mapping_assignment || alpn == Some(control_auth::DEVICE_LOG_TLS_ALPN);
    let p2p_managed = device_logs || alpn == Some(control_auth::MANAGED_P2P_TLS_ALPN);
    let work_revision = p2p_managed || alpn == Some(control_auth::REVISION_TLS_ALPN);
    let compression_policy = work_revision || alpn == Some(control_auth::POLICY_TLS_ALPN);
    let native =
        compression_policy || alpn == Some(control_auth::TLS_ALPN) || ddns || proxy_protocol_v1;
    let relay = alpn == Some(relay_auth::TLS_ALPN);
    let visitor = alpn == Some(visitor_auth::TLS_ALPN);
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
            !native && !relay && !visitor && !http2 && !http1,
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
    Ok(Secured {
        stream: Box::new(tls),
        fingerprint,
        native,
        relay,
        visitor,
        http2,
        http1,
        compression_policy,
        work_revision,
        p2p_managed,
        device_logs,
        mapping_assignment,
        xtcp_retry,
        p2p_link_bandwidth,
        ddns,
        proxy_protocol_v1,
        control_extensions,
        control_liveness,
        outer_path: outer_path.as_ref().map(|outer| outer.path().to_owned()),
    })
}
