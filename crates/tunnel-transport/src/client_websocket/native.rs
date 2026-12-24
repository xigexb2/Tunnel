//! 经原生 TLS 或 WebSocket 内层 TLS 建立正式设备控制连接

use crate::{ClientConnector, Io, Socket, WsByteStream};
use anyhow::{Context, Result, ensure};
use rustls::pki_types::ServerName;
use std::{sync::Arc, time::Duration};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{
        client::IntoClientRequest,
        http::{HeaderValue, Uri},
    },
};
use tunnel_protocol::{
    CONTROL, IO_TIMEOUT_SECS, PEER_GENERATION, control_auth, device_profile::DeviceProfile,
};

pub(super) async fn connect(
    endpoint: &Uri,
    connector: &ClientConnector,
    mut capabilities: control_auth::Capabilities,
    profile: Option<DeviceProfile>,
    ddns: bool,
    proxy_v1: bool,
) -> Result<Socket> {
    ensure!(
        endpoint.path() == "/"
            && endpoint.query().is_none()
            && endpoint
                .authority()
                .is_some_and(|authority| !authority.as_str().contains('@')),
        "原生控制入口只接受主机和显式端口"
    );
    let host = endpoint.host().context("控制入口缺少主机")?;
    let host = host.trim_matches(['[', ']']);
    let port = endpoint
        .port_u16()
        .filter(|port| *port != 0)
        .context("原生控制入口必须指定非零端口")?;
    let name = ServerName::try_from(host.to_owned())?;
    timeout(Duration::from_secs(IO_TIMEOUT_SECS), async {
        let tcp = connector.dialer.connect_tcp(host, port).await?;
        crate::tune_tcp(&tcp);
        let carrier: Box<dyn Io> = Box::new(tcp);
        let carrier = if endpoint.scheme_str() == Some("ws") {
            outer_upgrade(endpoint, carrier).await?
        } else {
            carrier
        };
        let mut config = (**connector.tls.config()).clone();
        let mut protocols = vec![
            control_auth::P2P_LINK_TLS_ALPN.to_vec(),
            control_auth::XTCP_RETRY_TLS_ALPN.to_vec(),
            control_auth::MAPPING_ASSIGNMENT_TLS_ALPN.to_vec(),
            control_auth::DEVICE_LOG_TLS_ALPN.to_vec(),
            control_auth::MANAGED_P2P_TLS_ALPN.to_vec(),
            control_auth::REVISION_TLS_ALPN.to_vec(),
            control_auth::POLICY_TLS_ALPN.to_vec(),
            control_auth::TLS_ALPN.to_vec(),
        ];
        // 换证和统计补报等单次控制请求不建立心跳会话。
        if capabilities.heartbeat_secs.is_some() {
            let extension = if ddns && proxy_v1 {
                Some(control_auth::DDNS_PROXY_V1_TLS_ALPN.to_vec())
            } else if ddns {
                Some(control_auth::DDNS_TLS_ALPN.to_vec())
            } else if proxy_v1 {
                Some(control_auth::PROXY_V1_TLS_ALPN.to_vec())
            } else {
                None
            };
            protocols.splice(
                ..0,
                [
                    control_auth::RESOURCES_TLS_ALPN.to_vec(),
                    control_auth::EXTENSIONS_TLS_ALPN.to_vec(),
                    control_auth::LIVENESS_TLS_ALPN.to_vec(),
                ],
            );
            if let Some(extension) = extension {
                protocols.insert(0, extension);
            }
        }
        config.alpn_protocols = protocols;
        let tls = TlsConnector::from(Arc::new(config))
            .connect(name, carrier)
            .await?;
        let alpn = tls.get_ref().1.alpn_protocol();
        let resources = matches!(
            alpn,
            Some(
                control_auth::DDNS_PROXY_V1_TLS_ALPN
                    | control_auth::DDNS_TLS_ALPN
                    | control_auth::PROXY_V1_TLS_ALPN
                    | control_auth::RESOURCES_TLS_ALPN,
            )
        );
        let liveness = resources
            || matches!(
                alpn,
                Some(
                    control_auth::DDNS_PROXY_V1_TLS_ALPN
                        | control_auth::DDNS_TLS_ALPN
                        | control_auth::PROXY_V1_TLS_ALPN
                        | control_auth::EXTENSIONS_TLS_ALPN
                        | control_auth::LIVENESS_TLS_ALPN,
                )
            );
        if !liveness {
            capabilities.heartbeat_secs = None;
        }
        let policy_capable = [
            control_auth::DDNS_PROXY_V1_TLS_ALPN,
            control_auth::DDNS_TLS_ALPN,
            control_auth::PROXY_V1_TLS_ALPN,
            control_auth::RESOURCES_TLS_ALPN,
            control_auth::EXTENSIONS_TLS_ALPN,
            control_auth::LIVENESS_TLS_ALPN,
            control_auth::P2P_LINK_TLS_ALPN,
            control_auth::XTCP_RETRY_TLS_ALPN,
            control_auth::MAPPING_ASSIGNMENT_TLS_ALPN,
            control_auth::DEVICE_LOG_TLS_ALPN,
            control_auth::MANAGED_P2P_TLS_ALPN,
            control_auth::REVISION_TLS_ALPN,
            control_auth::POLICY_TLS_ALPN,
        ];
        if alpn.is_none_or(|protocol| !policy_capable.contains(&protocol)) {
            ensure!(
                alpn == Some(control_auth::TLS_ALPN),
                "未协商原生控制 TLS 应用协议"
            );
            capabilities.relay_compression = None;
        }
        negotiate(
            Some(connector),
            Socket::native(Box::new(tls))
                .with_device_resources(resources)
                .with_protocol(tunnel_protocol::binary::envelope::Protocol::Control),
            capabilities,
            liveness,
            profile,
        )
        .await
    })
    .await
    .context("原生控制连接超时")?
}

async fn outer_upgrade(endpoint: &Uri, carrier: Box<dyn Io>) -> Result<Box<dyn Io>> {
    let authority = endpoint.authority().context("控制入口缺少主机")?;
    let mut request = format!("ws://{authority}{CONTROL}").into_client_request()?;
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(control_auth::OUTER_WS_PROTOCOL),
    );
    let (stream, response) =
        client_async_with_config(request, carrier, Some(crate::limits())).await?;
    let mut protocols = response.headers().get_all("sec-websocket-protocol").iter();
    ensure!(
        protocols
            .next()
            .is_some_and(|value| value == control_auth::OUTER_WS_PROTOCOL)
            && protocols.next().is_none(),
        "网关未确认控制 WS 内层 TLS 协议"
    );
    Ok(Box::new(WsByteStream::new(stream)))
}

pub(super) async fn negotiate(
    connector: Option<&ClientConnector>,
    mut socket: Socket,
    capabilities: control_auth::Capabilities,
    liveness: bool,
    profile: Option<DeviceProfile>,
) -> Result<Socket> {
    let oidc_access = match crate::oidc_token::load_with_endpoint(connector.is_some()).await? {
        Some(value) => Some(value.to_str()?.to_owned()),
        None => None,
    };
    let authorization = match connector {
        Some(connector) => connector.token.header().to_str()?.to_owned(),
        None => String::new(),
    };
    let report_generation = capabilities.udp_session;
    let requested_heartbeat = capabilities.heartbeat_secs;
    crate::send(
        &mut socket,
        &control_auth::Hello {
            generation: PEER_GENERATION,
            authorization,
            oidc_access,
            capabilities,
            profile,
        },
    )
    .await?;
    let ready: control_auth::Ready = crate::receive(&mut socket)
        .await
        .context("原生控制认证失败")?;
    let generation = crate::check_generation(ready.generation)?;
    ensure!(
        match ready.heartbeat_secs {
            Some(secs) =>
                liveness
                    && control_auth::valid_heartbeat_secs(secs)
                    && requested_heartbeat == Some(secs),
            None => !liveness,
        },
        "网关控制心跳间隔无效"
    );
    if report_generation {
        tracing::info!(peer_generation = generation, "已确认网关协议代次");
    }
    Ok(socket.with_control_heartbeat(ready.heartbeat_secs))
}
