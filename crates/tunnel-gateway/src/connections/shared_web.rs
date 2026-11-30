//! 共端口按 Host、URL 路径和升级协议限定外层 WS 的角色

use super::WebHost;
use anyhow::{Context, Result, bail, ensure};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        http::{HeaderValue, StatusCode},
    },
};
use tunnel_protocol::{CONTROL, RELAY, control_auth, relay_auth};
use tunnel_transport::{Io, WsByteStream, limits};

pub(super) enum Outer {
    Ws(String),
    Http(String),
}

impl Outer {
    pub(super) fn path(&self) -> &str {
        match self {
            Self::Ws(path) | Self::Http(path) => path,
        }
    }
}

pub(super) async fn accept(
    tcp: TcpStream,
    host: Option<&WebHost>,
) -> Result<(Box<dyn Io>, Option<Outer>)> {
    let mut prefix = [0];
    ensure!(tcp.peek(&mut prefix).await? != 0, "设备 Web 连接已关闭");
    match prefix[0] {
        0x16 => Ok((Box::new(tcp), None)),
        b'O' => {
            let (stream, path) = super::http1::accept_outer(Box::new(tcp), host).await?;
            Ok((stream, Some(Outer::Http(path))))
        }
        b'G' => {
            let mut path = None;
            #[expect(clippy::result_large_err)]
            let callback = |request: &Request, mut response: Response| {
                let expected = expected_protocol(request.uri().path(), host.is_some());
                let mut offered = request.headers().get_all("sec-websocket-protocol").iter();
                let protocol = offered.next().filter(|_| offered.next().is_none());
                if let Some(expected) = expected
                    && protocol.is_some_and(|value| value == expected)
                    && request.uri().query().is_none()
                    && host.is_none_or(|host| host.accepts(request.uri(), request.headers()))
                {
                    path = Some(request.uri().path().to_owned());
                    response
                        .headers_mut()
                        .insert("sec-websocket-protocol", HeaderValue::from_static(expected));
                    return Ok(response);
                }
                let mut error = ErrorResponse::new(None);
                *error.status_mut() = StatusCode::FORBIDDEN;
                Err(error)
            };
            let stream = accept_hdr_async_with_config(
                Box::new(tcp) as Box<dyn Io>,
                callback,
                Some(limits()),
            )
            .await?;
            Ok((
                Box::new(WsByteStream::new(stream)),
                Some(Outer::Ws(path.context("缺少已授权的设备 Web 路径")?)),
            ))
        }
        _ => bail!("设备 Web 入口需要 TLS 或 WS 内层 TLS"),
    }
}

fn expected_protocol(path: &str, shared: bool) -> Option<&'static str> {
    match path {
        CONTROL if shared => Some(control_auth::OUTER_WS_PROTOCOL),
        RELAY if shared => Some(relay_auth::OUTER_WS_PROTOCOL),
        path if tunnel_protocol::validate_path(path).is_ok() => {
            Some(tunnel_protocol::VISIT_OUTER_WS_PROTOCOL)
        }
        _ => None,
    }
}
