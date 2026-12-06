//! 通过独立的 TCP/TLS 或 QUIC 入口协商托管访问。

use super::Capabilities;
use crate::{ClientConnector, Io, QuicStream, Socket};
use anyhow::{Context, Result, ensure};
use quinn::{Endpoint, TransportConfig, crypto::rustls::QuicClientConfig};
use rustls::pki_types::ServerName;
use std::{sync::Arc, time::Duration};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::http::Uri;
use tunnel_protocol::{IO_TIMEOUT_SECS, PEER_GENERATION, binary::envelope::Protocol, visitor_auth};

pub(super) async fn connect(
    endpoint: &str,
    path: &str,
    connector: &ClientConnector,
    caps: Capabilities<'_>,
) -> Result<(Socket, bool)> {
    tunnel_protocol::validate_path(path)?;
    let uri: Uri = endpoint.parse()?;
    ensure!(
        uri.path() == "/"
            && uri.query().is_none()
            && uri
                .authority()
                .is_some_and(|authority| !authority.as_str().contains('@')),
        "原生访问者入口只接受主机和显式端口"
    );
    let host = uri
        .host()
        .context("访问者入口缺少主机")?
        .trim_matches(['[', ']']);
    let port = uri
        .port_u16()
        .filter(|port| *port != 0)
        .context("访问者入口须指定非零端口")?;
    let attempt = caps
        .p2p_attempt
        .map(str::parse)
        .transpose()
        .context("XTCP 尝试标识无效")?;
    let mut crypto = (**connector.tls.config()).clone();
    crypto.alpn_protocols = vec![visitor_auth::TLS_ALPN.to_vec()];
    timeout(Duration::from_secs(IO_TIMEOUT_SECS), async {
        let stream: Box<dyn Io> = if uri.scheme_str() == Some("quic") {
            Box::new(connect_quic(connector, host, port, crypto).await?)
        } else {
            let tcp = connector.dialer.connect_tcp(host, port).await?;
            crate::tune_tcp(&tcp);
            let name = ServerName::try_from(host.to_owned())?;
            let stream = TlsConnector::from(Arc::new(crypto))
                .connect(name, tcp)
                .await?;
            ensure!(
                stream.get_ref().1.alpn_protocol() == Some(visitor_auth::TLS_ALPN),
                "网关未协商访问者 TLS 协议"
            );
            Box::new(stream)
        };
        let mut socket = Socket::native(stream).with_protocol(Protocol::Visitor);
        let oidc_access = crate::oidc_token::load()
            .await?
            .map(|value| value.to_str().map(str::to_owned))
            .transpose()?;
        crate::send(
            &mut socket,
            &visitor_auth::Hello {
                generation: PEER_GENERATION,
                path: path.to_owned(),
                authorization: connector.token.header().to_str()?.to_owned(),
                oidc_access,
                udp_session: caps.udp_session,
                p2p_traffic: caps.p2p_traffic,
                p2p_prewarm: caps.p2p_prewarm,
                p2p_attempt: attempt,
                p2p_backoff: caps.p2p_backoff.map(|reason| reason.code().to_owned()),
            },
        )
        .await?;
        let ready: visitor_auth::Ready = crate::receive(&mut socket)
            .await
            .context("原生访问者认证失败")?;
        crate::check_generation(ready.generation)?;
        ensure!(
            ready.p2p_traffic == caps.p2p_traffic && ready.p2p_prewarm == caps.p2p_prewarm,
            "网关未确认访问者请求的 XTCP 能力"
        );
        Ok((
            socket.with_p2p_traffic_checkpoint(ready.p2p_traffic),
            ready.p2p_traffic,
        ))
    })
    .await
    .context("原生访问者入口连接超时")?
}

async fn connect_quic(
    connector: &ClientConnector,
    host: &str,
    port: u16,
    crypto: rustls::ClientConfig,
) -> Result<QuicStream> {
    ensure!(
        !connector.dialer.uses_proxy_for(host, port),
        "上行代理无法承载 QUIC 访问者连接"
    );
    let crypto =
        QuicClientConfig::with_initial(Arc::new(crypto), tunnel_pki::quic_initial_suite())?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = TransportConfig::default();
    transport
        .crypto_buffer_size(tunnel_pki::QUIC_CRYPTO_BUFFER_BYTES)
        .max_concurrent_bidi_streams(0_u8.into())
        .max_concurrent_uni_streams(0_u8.into())
        .datagram_receive_buffer_size(None)
        .keep_alive_interval(Some(Duration::from_secs(10)));
    config.transport_config(Arc::new(transport));
    let mut error = None;
    for address in connector.dialer.resolve(host, port).await? {
        let result = async {
            let endpoint = Endpoint::client(connector.dialer.bind_address(address))?;
            let connection = endpoint.connect_with(config.clone(), address, host)?;
            let connection = timeout(Duration::from_secs(3), connection).await??;
            let (send, recv) = connection.open_bi().await?;
            Ok::<_, anyhow::Error>(QuicStream::new(send, recv).with_endpoint(endpoint))
        }
        .await;
        match result {
            Ok(stream) => return Ok(stream),
            Err(reason) => error = Some(reason),
        }
    }
    Err(error.unwrap_or_else(|| anyhow::anyhow!("访问者地址解析为空")))
}
