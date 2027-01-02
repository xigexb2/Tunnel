//! HTTP/1 流式转发与有界 WAF 检查。每个请求和响应共享同一规则事务。

use anyhow::Result;
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::{
    HeaderMap, Request, Response, StatusCode, Version,
    body::{Body, Frame, Incoming, SizeHint},
    header,
};
use std::{
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    sync::{Semaphore, SemaphorePermit},
    task::JoinSet,
    time::timeout,
};
use tunnel_waf::{
    Decision, Engine, Header, Request as WafRequest, Response as WafResponse, Session,
};

// 按双向消息体的 MiB 预算预留并发名额。默认最多 32 个事务，调大消息体上限时同步降并发。
static WAF_SLOTS: Semaphore = Semaphore::const_new(128);

fn reserve(engine: &Engine) -> Result<SemaphorePermit<'static>, StatusCode> {
    let mib = engine.limits().max_body_bytes.div_ceil(1024 * 1024);
    WAF_SLOTS
        .try_acquire_many((mib.max(2) * 2) as u32)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

pub(in crate::ingress) enum Payload {
    Data(Bytes),
    Streaming {
        body: Incoming,
        _drivers: Option<JoinSet<()>>,
    },
}

impl Body for Payload {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match self.get_mut() {
            Self::Data(bytes) if bytes.is_empty() => Poll::Ready(None),
            Self::Data(bytes) => Poll::Ready(Some(Ok(Frame::data(std::mem::take(bytes))))),
            Self::Streaming { body, .. } => match Pin::new(body).poll_frame(context) {
                // 禁止通过尾部字段重新引入已经清洗的路由、认证和逐跳头。
                Poll::Ready(Some(Ok(frame))) if frame.is_trailers() => Poll::Ready(None),
                result => result,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Data(bytes) => bytes.is_empty(),
            Self::Streaming { body, .. } => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Data(bytes) => SizeHint::with_exact(bytes.len() as u64),
            Self::Streaming { body, .. } => body.size_hint(),
        }
    }
}

pub(in crate::ingress) struct Check<'a> {
    engine: &'a Engine,
    session: Session<'a>,
    peer: SocketAddr,
    local: SocketAddr,
    _slot: SemaphorePermit<'static>,
}

fn fields(headers: &HeaderMap) -> Result<Vec<Header>> {
    headers
        .iter()
        .map(|(name, value)| {
            Ok(Header {
                name: name.as_str().to_owned(),
                value: std::str::from_utf8(value.as_bytes())?.to_owned(),
            })
        })
        .collect()
}

fn protocol(version: Version) -> &'static str {
    match version {
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    }
}

async fn buffered(body: Incoming, engine: &Engine, response: bool) -> Result<Bytes, StatusCode> {
    let limit = engine.limits().max_body_bytes;
    let oversized = if response {
        StatusCode::BAD_GATEWAY
    } else {
        StatusCode::PAYLOAD_TOO_LARGE
    };
    if body.size_hint().lower() > limit as u64 {
        return Err(oversized);
    }
    let collected = timeout(
        engine.limits().timeout(),
        Limited::new(body, limit).collect(),
    )
    .await;
    match collected {
        Ok(Ok(data)) => Ok(data.to_bytes()),
        Ok(Err(error))
            if error
                .downcast_ref::<http_body_util::LengthLimitError>()
                .is_some() =>
        {
            Err(oversized)
        }
        Ok(Err(_)) if response => Err(StatusCode::BAD_GATEWAY),
        Ok(Err(_)) => Err(StatusCode::BAD_REQUEST),
        Err(_) if response => Err(StatusCode::GATEWAY_TIMEOUT),
        Err(_) => Err(StatusCode::REQUEST_TIMEOUT),
    }
}

impl<'a> Check<'a> {
    pub(super) async fn request(
        engine: Option<&'a Engine>,
        request: Request<Incoming>,
        peer: SocketAddr,
        local: SocketAddr,
    ) -> Result<(Request<Payload>, Option<Self>), StatusCode> {
        let Some(engine) = engine else {
            return Ok((
                request.map(|body| Payload::Streaming {
                    body,
                    _drivers: None,
                }),
                None,
            ));
        };
        let slot = reserve(engine)?;
        let (parts, body) = request.into_parts();
        let body = buffered(body, engine, false).await?;
        let (request, check) =
            Self::begin(engine, Request::from_parts(parts, body), peer, local, slot)?;
        Ok((request, Some(check)))
    }

    /// 已被 HTTP/3 流按消息分帧的请求也沿用相同的 WAF 事务和内存预算。
    pub(in crate::ingress) fn collected(
        engine: &'a Engine,
        request: Request<Bytes>,
        peer: SocketAddr,
        local: SocketAddr,
    ) -> Result<(Request<Payload>, Self), StatusCode> {
        if request.body().len() > engine.limits().max_body_bytes {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let slot = reserve(engine)?;
        Self::begin(engine, request, peer, local, slot)
    }

    fn begin(
        engine: &'a Engine,
        request: Request<Bytes>,
        peer: SocketAddr,
        local: SocketAddr,
        slot: SemaphorePermit<'static>,
    ) -> Result<(Request<Payload>, Self), StatusCode> {
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        let (parts, body) = request.into_parts();
        let headers = fields(&parts.headers).map_err(|_| StatusCode::BAD_REQUEST)?;
        let remote_addr = peer.ip().to_string();
        let server_addr = local.ip().to_string();
        let request = WafRequest {
            method: parts.method.as_str(),
            path: parts.uri.path_and_query().map_or("/", |v| v.as_str()),
            protocol: protocol(parts.version),
            headers: &headers,
            body: &body,
            remote_addr: Some(&remote_addr),
            remote_port: Some(peer.port()),
            server_addr: Some(&server_addr),
            server_port: Some(local.port()),
            response: None,
        };
        let session =
            tokio::task::block_in_place(|| engine.begin(&request)).map_err(|_| unavailable)?;
        let mut check = Self {
            engine,
            session,
            peer,
            local,
            _slot: slot,
        };
        let decision = tokio::task::block_in_place(|| check.session.request_decision())
            .map_err(|_| unavailable)?;
        check.decide(decision, "request")?;
        Ok((Request::from_parts(parts, Payload::Data(body)), check))
    }

    pub(in crate::ingress) async fn response(
        mut self,
        response: Response<Incoming>,
        drivers: JoinSet<()>,
    ) -> Result<Response<Payload>, StatusCode> {
        let (parts, body) = response.into_parts();
        let event_stream = parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/event-stream"));
        let headers = fields(&parts.headers).map_err(|_| StatusCode::BAD_GATEWAY)?;
        let version = protocol(parts.version);
        if event_stream {
            // 事件流无固定结束边界，只检查响应头，按需流式转发并持有驱动任务。
            self.inspect(parts.status, version, &headers, &[])?;
            return Ok(Response::from_parts(
                parts,
                Payload::Streaming {
                    body,
                    _drivers: Some(drivers),
                },
            ));
        }
        let body = buffered(body, self.engine, true).await?;
        self.inspect(parts.status, version, &headers, &body)?;
        Ok(Response::from_parts(parts, Payload::Data(body)))
    }

    pub(super) fn upgrade(mut self, response: &Response<Incoming>) -> Result<(), StatusCode> {
        let headers = fields(response.headers()).map_err(|_| StatusCode::BAD_GATEWAY)?;
        self.inspect(
            response.status(),
            protocol(response.version()),
            &headers,
            &[],
        )
    }

    fn inspect(
        &mut self,
        status: StatusCode,
        protocol: &str,
        headers: &[Header],
        body: &[u8],
    ) -> Result<(), StatusCode> {
        let response = WafResponse {
            status: status.as_u16(),
            protocol,
            headers,
            body,
        };
        let decision = tokio::task::block_in_place(|| self.session.inspect_response(response))
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        self.decide(decision, "response")
    }

    fn decide(&mut self, decision: Decision, stage: &'static str) -> Result<(), StatusCode> {
        let (action, findings) = match decision {
            Decision::Allow => return Ok(()),
            Decision::Detect(findings) => ("detect", findings),
            Decision::Block(findings) => ("block", findings),
        };
        let rules = findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect::<Vec<_>>()
            .join(",");
        tracing::info!(target: "tunnel_endpoint::security", peer = %self.peer, local = %self.local,
            security_layer = "waf", stage, action, rule_ids = %rules, "Endpoint HTTP 安全检查命中规则");
        if action == "block" {
            self.session.abort();
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(())
    }
}
