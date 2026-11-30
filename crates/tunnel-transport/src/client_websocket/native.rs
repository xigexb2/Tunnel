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
use tunnel_protocol::{CONTROL, IO_TIMEOUT_SECS, PEER_GENERATION, control_auth};

pub(super) async fn connect(
    endpoint: &Uri,
    connector: &ClientConnector,
    mut capabilities: control_auth::Capabilities,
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
        config.alpn_protocols = vec![
            control_auth::XTCP_RETRY_TLS_ALPN.to_vec(),
            control_auth::MAPPING_ASSIGNMENT_TLS_ALPN.to_vec(),
            control_auth::DEVICE_LOG_TLS_ALPN.to_vec(),
            control_auth::MANAGED_P2P_TLS_ALPN.to_vec(),
            control_auth::REVISION_TLS_ALPN.to_vec(),
            control_auth::POLICY_TLS_ALPN.to_vec(),
            control_auth::TLS_ALPN.to_vec(),
        ];
        let tls = TlsConnector::from(Arc::new(config))
            .connect(name, carrier)
            .await?;
        let alpn = tls.get_ref().1.alpn_protocol();
        let policy_capable = [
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
        negotiate(connector, Socket::native(Box::new(tls)), capabilities).await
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

async fn negotiate(
    connector: &ClientConnector,
    mut socket: Socket,
    capabilities: control_auth::Capabilities,
) -> Result<Socket> {
    let oidc_access = match crate::oidc_token::load().await? {
        Some(value) => Some(value.to_str()?.to_owned()),
        None => None,
    };
    let report_generation = capabilities.udp_session;
    crate::send(
        &mut socket,
        &control_auth::Hello {
            generation: PEER_GENERATION,
            authorization: connector.token.header().to_str()?.to_owned(),
            oidc_access,
            capabilities,
            profile: None,
        },
    )
    .await?;
    let ready: control_auth::Ready = crate::receive(&mut socket)
        .await
        .context("原生控制认证失败")?;
    let generation = crate::check_generation(ready.generation)?;
    if report_generation {
        tracing::info!(peer_generation = generation, "已协商网关兼容代次");
    }
    Ok(socket)
}
