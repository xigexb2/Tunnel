//! 从 TCP 或外层 WebSocket 建立原生双向 TLS 工作中继

use crate::{
    ClientConnector, Io, Socket, WsByteStream, check_generation, limits, receive, send,
    tune_relay_tcp,
};
use anyhow::{Context, Result, ensure};
use rustls::pki_types::ServerName;
use std::{sync::Arc, time::Duration};
use tokio::{io::AsyncReadExt, time::timeout};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{
        client::IntoClientRequest,
        http::{HeaderValue, Uri},
    },
};
use tunnel_protocol::{
    IO_TIMEOUT_SECS, MAX_FRAME, PEER_GENERATION, RELAY,
    binary::{
        self,
        envelope::{self, Protocol},
        message::WireMessage,
    },
    relay_auth,
};

pub(super) async fn connect(
    connector: &ClientConnector,
    endpoint: &Uri,
    hostname: &str,
    port: u16,
    features: relay_auth::RelayFeatures,
    tcp_keepalive_secs: u16,
) -> Result<Socket> {
    let tcp = connector.dialer.connect_tcp(hostname, port).await?;
    tune_relay_tcp(&tcp, tcp_keepalive_secs);
    let mut carrier: Box<dyn Io> = Box::new(tcp);
    if endpoint.scheme_str() == Some("ws") {
        let authority = endpoint.authority().context("中继缺少主机")?;
        let mut request = format!("ws://{authority}{RELAY}").into_client_request()?;
        request.headers_mut().insert(
            "sec-websocket-protocol",
            HeaderValue::from_static(relay_auth::OUTER_WS_PROTOCOL),
        );
        let (stream, response) = client_async_with_config(request, carrier, Some(limits())).await?;
        ensure!(
            response
                .headers()
                .get("sec-websocket-protocol")
                .is_some_and(|value| value == relay_auth::OUTER_WS_PROTOCOL),
            "网关未确认 WS 内层 TLS 协议"
        );
        carrier = Box::new(WsByteStream::new(stream));
    }
    let name = ServerName::try_from(hostname.to_owned())?;
    let mut config = (**connector.tls.config()).clone();
    config.alpn_protocols = vec![relay_auth::TLS_ALPN.to_vec()];
    let tls = TlsConnector::from(Arc::new(config))
        .connect(name, carrier)
        .await?;
    ensure!(
        tls.get_ref().1.alpn_protocol() == Some(relay_auth::TLS_ALPN),
        "未协商原生中继 TLS 应用协议"
    );
    let mut socket = Socket::native(Box::new(tls)).with_protocol(Protocol::Relay);
    send(
        &mut socket,
        &relay_auth::Hello {
            generation: PEER_GENERATION,
            authorization: connector.token.header().to_str()?.to_owned(),
            features,
        },
    )
    .await?;
    let ready: relay_auth::Ready = if features.multiplex {
        let mut carrier = socket.into_relay_carrier()?;
        let ready = timeout(
            Duration::from_secs(IO_TIMEOUT_SECS),
            receive_ready(&mut *carrier),
        )
        .await
        .context("原生中继认证超时")?
        .context("原生中继认证失败")?;
        socket = Socket::native(carrier).with_protocol(Protocol::Relay);
        ready
    } else {
        receive(&mut socket).await.context("原生中继认证失败")?
    };
    check_generation(ready.generation)?;
    ensure!(ready.features == features, "网关未确认请求的工作中继功能");
    Ok(socket.with_relay_compression(features.compression))
}

async fn receive_ready(carrier: &mut dyn Io) -> Result<relay_auth::Ready> {
    // 网关可以紧跟认证应答发送复用帧，只读取应答声明的字节。
    let length = carrier.read_u32().await? as usize;
    ensure!(
        (envelope::OVERHEAD..=MAX_FRAME).contains(&length),
        "原生中继认证应答长度无效"
    );
    let mut frame = vec![0; length];
    carrier.read_exact(&mut frame).await?;
    let (command, payload) = envelope::decode(&frame, Protocol::Relay, 0)?;
    let ready: relay_auth::Ready = binary::decode(payload)?;
    ensure!(ready.command() == command, "原生中继认证应答命令不匹配");
    Ok(ready)
}
