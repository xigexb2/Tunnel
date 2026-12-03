//! 访问端在同一双向 TLS 会话内申请并配对上传和下载流

use super::{
    ALPN, HEADER_BYTES, HttpStream, KIND_HEADER, SEND_BYTES, SESSION_HEADER, SESSION_SUFFIX,
    STREAM_WINDOW,
};
use crate::{
    ClientConnector, Io, Socket, generation_header, oidc_token, peer_generation, tune_tcp,
};
use anyhow::{Context, Result, ensure};
use std::{sync::Arc, time::Duration};
use tokio::{sync::oneshot, task::JoinSet, time::timeout};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::http::{
    self, HeaderValue, Method, Request, StatusCode, Uri, Version, header::AUTHORIZATION,
};
use tunnel_protocol::{
    IO_TIMEOUT_SECS, OIDC_ACCESS_HEADER, PEER_GENERATION_HEADER, binary::envelope::Protocol,
};

const DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

pub async fn connect(
    endpoint: &str,
    path: &str,
    connector: &ClientConnector,
    kind: &str,
) -> Result<Socket> {
    tunnel_protocol::validate_path(path)?;
    let (authority, plain) = match endpoint.strip_prefix("http+h2://") {
        Some(authority) => (authority, true),
        None => (
            endpoint
                .strip_prefix("https://")
                .context("HTTP 双流入口协议不受支持")?,
            false,
        ),
    };
    let uri: Uri = format!("https://{authority}{path}{SESSION_SUFFIX}").parse()?;
    ensure!(
        uri.scheme_str() == Some("https")
            && uri.query().is_none()
            && uri
                .authority()
                .is_some_and(|authority| !authority.as_str().contains('@')),
        "HTTP 双流只接受合法的 HTTPS 入口"
    );
    let host = uri.host().context("入口缺少主机")?.trim_matches(['[', ']']);
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
    let port = uri.port_u16().unwrap_or(if plain { 80 } else { 443 });
    timeout(Duration::from_secs(IO_TIMEOUT_SECS), async {
        let tcp = connector
            .dialer
            .connect_tcp(host, port)
            .await
            .context("拨号 HTTPS 入口")?;
        tune_tcp(&tcp);
        let carrier: Box<dyn Io> = Box::new(tcp);
        let carrier = if plain {
            super::http1::open_outer(carrier, authority, path).await?
        } else {
            carrier
        };
        let mut config = connector.tls.config().as_ref().clone();
        config.alpn_protocols = vec![ALPN.to_vec()];
        let tls = TlsConnector::from(Arc::new(config))
            .connect(name, carrier)
            .await?;
        ensure!(
            tls.get_ref().1.alpn_protocol() == Some(ALPN),
            "网关未协商 HTTP/2 双流"
        );
        let access = oidc_token::load().await?;
        let auth = connector.token.header();

        let (sender, mut connection) = h2::client::Builder::new()
            .enable_push(false)
            .initial_window_size(STREAM_WINDOW)
            .initial_connection_window_size(STREAM_WINDOW)
            .max_header_list_size(HEADER_BYTES)
            .max_send_buffer_size(SEND_BYTES)
            .handshake(tls)
            .await?;
        let mut driver = JoinSet::new();
        let (driver_lifetime, stream_released) = oneshot::channel();
        let connection_handle = sender.clone();
        driver.spawn(async move {
            // 保留连接引用，避免最后一个流释放时 h2 抢在待发尾帧之前关闭连接。
            let _connection_handle = connection_handle;
            let result = tokio::select! {
                result = &mut connection => result,
                _ = stream_released => match timeout(DRAIN_TIMEOUT, connection).await {
                    Ok(result) => result,
                    Err(_) => return,
                },
            };
            if let Err(error) = result {
                tracing::debug!(%error, "HTTP 双流底层连接已结束");
            }
        });
        let mut sender = sender.ready().await?;
        let mut create = request(&uri, Method::POST, &auth, access.as_ref(), None)?;
        create
            .headers_mut()
            .insert(KIND_HEADER, HeaderValue::from_str(kind)?);
        let (response, _) = sender.send_request(create, true)?;
        let response = response.await?;
        ensure!(
            response.status() == StatusCode::CREATED,
            "HTTP 双流会话申请被拒绝，状态 {}",
            response.status()
        );
        peer_generation(response.headers())?;
        let session = response
            .headers()
            .get(SESSION_HEADER)
            .context("HTTP 双流缺少会话标识")?;
        let upload = request(&uri, Method::PUT, &auth, access.as_ref(), Some(session))?;
        let download = request(&uri, Method::GET, &auth, access.as_ref(), Some(session))?;
        let mut sender = sender.ready().await?;
        let (upload_status, outbound) = sender.send_request(upload, false)?;
        let (download_status, _) = sender.send_request(download, true)?;
        let (upload_status, download_status) = tokio::try_join!(upload_status, download_status)?;
        ensure!(
            upload_status.status() == StatusCode::NO_CONTENT
                && download_status.status() == StatusCode::OK,
            "HTTP 双流配对失败，上传状态 {}，下载状态 {}",
            upload_status.status(),
            download_status.status()
        );
        let mut stream = HttpStream::new(download_status.into_body(), outbound);
        // 配对失败时由 JoinSet 取消驱动。配对成功后允许释放业务流时排空尾帧。
        stream.driver_lifetime = Some(driver_lifetime);
        driver.detach_all();
        Ok(Socket::native(Box::new(stream)).with_protocol(Protocol::Visitor))
    })
    .await
    .context("配对 HTTPS 双流超时")?
}

fn request(
    uri: &Uri,
    method: Method,
    auth: &HeaderValue,
    access: Option<&HeaderValue>,
    session: Option<&HeaderValue>,
) -> Result<Request<()>, http::Error> {
    let mut request = Request::builder()
        .version(Version::HTTP_2)
        .method(method)
        .uri(uri.clone())
        .header(AUTHORIZATION, auth.clone())
        .header(PEER_GENERATION_HEADER, generation_header());
    if let Some(access) = access {
        request = request.header(OIDC_ACCESS_HEADER, access.clone());
    }
    if let Some(session) = session {
        request = request.header(SESSION_HEADER, session.clone());
    }
    request.body(())
}
