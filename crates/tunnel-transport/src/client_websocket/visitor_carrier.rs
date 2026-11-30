//! 设备业务通过外层 WS 接入，内层仍使用双向 TLS 和 WSS 鉴权

use crate::{ClientConnector, Io, WsByteStream, limits, tune_tcp};
use anyhow::{Context, Result, ensure};
use rustls::pki_types::ServerName;
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{
        client::IntoClientRequest,
        http::{HeaderValue, Uri},
    },
};
use tunnel_protocol::VISIT_OUTER_WS_PROTOCOL;

pub(super) async fn connect(uri: &Uri, tls: &ClientConnector) -> Result<Box<dyn Io>> {
    tunnel_protocol::validate_path(uri.path())?;
    ensure!(
        uri.query().is_none()
            && uri
                .authority()
                .is_some_and(|value| !value.as_str().contains('@')),
        "设备 WS 业务入口无效"
    );
    let host = uri
        .host()
        .context("设备 WS 业务入口缺少主机")?
        .trim_matches(['[', ']']);
    let port = uri
        .port_u16()
        .filter(|port| *port != 0)
        .context("设备 WS 业务入口必须指定非零端口")?;
    let name = ServerName::try_from(host.to_owned())?;
    let tcp = tls.dialer.connect_tcp(host, port).await?;
    tune_tcp(&tcp);
    let mut request = uri
        .to_string()
        .replacen("wss://", "ws://", 1)
        .into_client_request()?;
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(VISIT_OUTER_WS_PROTOCOL),
    );
    let (stream, response) =
        client_async_with_config(request, Box::new(tcp) as Box<dyn Io>, Some(limits())).await?;
    let mut offered = response.headers().get_all("sec-websocket-protocol").iter();
    ensure!(
        offered
            .next()
            .is_some_and(|value| value == VISIT_OUTER_WS_PROTOCOL)
            && offered.next().is_none(),
        "未协商设备业务 WS 内层 TLS"
    );
    Ok(Box::new(
        tls.tls.connect(name, WsByteStream::new(stream)).await?,
    ))
}
