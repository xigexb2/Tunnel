//! 使用独立的服务端认证 TLS 会话签发设备证书。

use crate::{DialConfig, Socket, dialer::Dialer, limits, receive, send, tune_tcp};
use anyhow::{Context, Result, ensure};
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
    IO_TIMEOUT_SECS, SUBPROTOCOL,
    device_key::{PATH, Request, Response, TLS_ALPN},
};

pub async fn issue(
    endpoint: &str,
    root: &str,
    dial: &DialConfig,
    request: &Request,
) -> Result<Response> {
    let uri: Uri = format!("{endpoint}{PATH}").parse()?;
    ensure!(
        uri.scheme_str() == Some("wss")
            && uri.path() == PATH
            && uri.query().is_none()
            && uri
                .authority()
                .is_some_and(|value| !value.as_str().contains('@')),
        "设备 key 签发入口需要 wss://主机[:端口]"
    );
    let host = uri
        .host()
        .context("设备 key 签发入口缺少主机")?
        .trim_matches(['[', ']']);
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
    let port = uri.port_u16().unwrap_or(443);
    let dialer = Dialer::new(dial)?;
    let mut config = tunnel_pki::client_tls(root, None)?;
    config.alpn_protocols.push(TLS_ALPN.to_vec());
    let tls = TlsConnector::from(Arc::new(config));
    let mut handshake = uri.to_string().into_client_request()?;
    handshake.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    timeout(Duration::from_secs(IO_TIMEOUT_SECS), async {
        let tcp = dialer
            .connect_tcp(host, port)
            .await
            .context("连接设备 key 签发入口")?;
        tune_tcp(&tcp);
        let secured = tls
            .connect(name, tcp)
            .await
            .context("验证设备 key 签发入口 TLS")?;
        let (websocket, upgrade) = client_async_with_config(
            handshake,
            Box::new(secured) as Box<dyn crate::Io>,
            Some(limits()),
        )
        .await
        .map_err(|_| anyhow::anyhow!("设备 key 签发入口 WebSocket 握手失败"))?;
        ensure!(
            upgrade
                .headers()
                .get("sec-websocket-protocol")
                .is_some_and(|value| value == SUBPROTOCOL),
            "设备 key 签发入口未确认协议"
        );
        let mut socket = Socket::websocket(websocket);
        send(&mut socket, request)
            .await
            .map_err(|_| anyhow::anyhow!("无法提交设备签发申请"))?;
        receive(&mut socket)
            .await
            .map_err(|_| anyhow::anyhow!("无法读取设备签发结果"))
    })
    .await
    .context("设备 key 签发超时")?
}
