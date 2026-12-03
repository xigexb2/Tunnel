//! 设备 HTTP/1.1 升级入口，复用原生映射授权和转发。

use super::{ControlCapabilities, Negotiated, Role, WebHost};
use anyhow::{Context, Result};
use http_body_util::Empty;
use hyper::{
    Method, Request, Response, StatusCode, Version,
    body::{Bytes, Incoming},
    header::{CONNECTION, HeaderName, HeaderValue, UPGRADE},
    service::service_fn,
    upgrade::OnUpgrade,
};
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use tokio::{
    sync::mpsc,
    task::JoinSet,
    time::{Duration, timeout},
};
use tunnel_protocol::{OIDC_ACCESS_HEADER, PEER_GENERATION_HEADER, binary::envelope::Protocol};
use tunnel_transport::{
    self as wire, Io, Socket,
    http_stream::{H1_OUTER_UPGRADE, H1_UPGRADE},
};

struct Handshake {
    stream: OnUpgrade,
    context: HandshakeContext,
}

enum Policy {
    Inner {
        role: Role,
        token: wire::TransportTokenGate,
        path: Option<String>,
    },
    Outer(Option<WebHost>),
}

impl Policy {
    fn protocol(&self) -> &'static str {
        match self {
            Self::Inner { .. } => H1_UPGRADE,
            Self::Outer(_) => H1_OUTER_UPGRADE,
        }
    }
}

pub(super) async fn negotiate(
    stream: Box<dyn Io>,
    role: &Role,
    token: &wire::TransportTokenGate,
    outer_path: Option<&str>,
) -> Result<Negotiated> {
    let (stream, accepted) = upgrade(
        stream,
        Policy::Inner {
            role: role.clone(),
            token: token.clone(),
            path: outer_path.map(str::to_owned),
        },
    )
    .await?;
    let capabilities = ControlCapabilities {
        peer_generation: accepted.generation,
        udp_session: true,
        ..ControlCapabilities::default()
    };
    Ok(Negotiated {
        socket: Socket::native(stream).with_protocol(Protocol::Visitor),
        path: accepted.path,
        capabilities,
        access_token: accepted.access_token,
        work: Default::default(),
    })
}

pub(super) async fn accept_outer(
    stream: Box<dyn Io>,
    host: Option<&WebHost>,
) -> Result<(Box<dyn Io>, String)> {
    let (stream, accepted) = upgrade(stream, Policy::Outer(host.cloned())).await?;
    Ok((stream, accepted.path))
}

struct HandshakeContext {
    path: String,
    generation: u8,
    access_token: Option<HeaderValue>,
}

async fn upgrade(stream: Box<dyn Io>, policy: Policy) -> Result<(Box<dyn Io>, HandshakeContext)> {
    let (send, mut requests) = mpsc::channel(1);
    let protocol = policy.protocol();
    let service = service_fn(move |request| {
        let status = match check(request, &policy) {
            Ok(handshake) => {
                if send.try_send(handshake).is_ok() {
                    StatusCode::SWITCHING_PROTOCOLS
                } else {
                    StatusCode::BAD_REQUEST
                }
            }
            Err(status) => status,
        };
        std::future::ready(Ok::<_, Infallible>(response(status, protocol)))
    });
    let mut driver = JoinSet::new();
    driver.spawn(
        hyper::server::conn::http1::Builder::new()
            .max_headers(32)
            .max_buf_size(8192)
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades(),
    );
    timeout(Duration::from_secs(5), async {
        let accepted = tokio::select! {
            biased;
            handshake = requests.recv() => handshake.context("HTTP/1.1 业务升级已结束")?,
            result = driver.join_next() => {
                if let Some(result) = result {
                    result??;
                }
                anyhow::bail!("HTTP/1.1 业务升级未授权");
            }
        };
        let stream = accepted.stream.await?;
        Ok((
            Box::new(TokioIo::new(stream)) as Box<dyn Io>,
            accepted.context,
        ))
    })
    .await
    .context("HTTP/1.1 业务入口升级超时")?
}

fn check(mut request: Request<Incoming>, policy: &Policy) -> Result<Handshake, StatusCode> {
    let uri = request.uri();
    let headers = request.headers();
    let accepted = match policy {
        Policy::Inner { role, token, path } => {
            let host_allowed = match role {
                Role::Visit => true,
                Role::SharedWeb(host) => host.accepts(uri, headers),
                _ => false,
            };
            request.method() == Method::GET
                && host_allowed
                && path.as_deref().is_none_or(|path| path == uri.path())
                && token.authorizes(headers)
        }
        Policy::Outer(host) => {
            request.method() == Method::OPTIONS
                && host.as_ref().is_none_or(|host| host.accepts(uri, headers))
                && !headers.contains_key(hyper::header::AUTHORIZATION)
                && !headers.contains_key(OIDC_ACCESS_HEADER)
        }
    };
    if !accepted
        || request.version() != Version::HTTP_11
        || uri.query().is_some()
        || tunnel_protocol::validate_path(uri.path()).is_err()
        || one(headers, UPGRADE).is_none_or(|value| value != policy.protocol())
        || one(headers, CONNECTION)
            .is_none_or(|value| !value.as_bytes().eq_ignore_ascii_case(b"upgrade"))
        || headers.contains_key("transfer-encoding")
        || (headers.contains_key("content-length")
            && one(headers, hyper::header::CONTENT_LENGTH).is_none_or(|value| value != "0"))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let generation = wire::peer_generation(headers).map_err(|_| StatusCode::BAD_REQUEST)?;
    let path = uri.path().to_owned();
    let access_token = one(headers, HeaderName::from_static(OIDC_ACCESS_HEADER)).cloned();
    Ok(Handshake {
        stream: hyper::upgrade::on(&mut request),
        context: HandshakeContext {
            path,
            generation,
            access_token,
        },
    })
}

fn one(headers: &hyper::HeaderMap, name: HeaderName) -> Option<&HeaderValue> {
    let mut values = headers.get_all(name).iter();
    values.next().filter(|_| values.next().is_none())
}

fn response(status: StatusCode, protocol: &'static str) -> Response<Empty<Bytes>> {
    let mut response = Response::new(Empty::new());
    *response.status_mut() = status;
    if status == StatusCode::SWITCHING_PROTOCOLS {
        let headers = response.headers_mut();
        headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(UPGRADE, HeaderValue::from_static(protocol));
        headers.insert(PEER_GENERATION_HEADER, wire::generation_header());
    }
    response
}
