//! 将完整消息编码为 HTTP 请求，并验证 HTTPS 和 WSS 目标的证书。

use super::super::messages::{self, InputKind, Messages};
use super::{IO_TIMEOUT, OPEN_TIMEOUT};
use anyhow::{Context, Result, ensure};
use axum::body::{Body, Bytes, to_bytes};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::{
    Method, Request, StatusCode, Uri,
    client::conn::http1,
    header::{self, HeaderValue},
};
use hyper_util::rt::TokioIo;
use percent_encoding::{NON_ALPHANUMERIC, percent_encode};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{task::JoinHandle, time::timeout};
use tokio_rustls::TlsConnector;
use tunnel_protocol::{
    Response,
    frame::MAX_UDP,
    http_headers,
    target::{TargetAdapter, TargetEncoding, TargetProtocol, TargetSettings},
};
use tunnel_transport::{self as wire, Io, Socket};

pub(super) struct Target<'a> {
    endpoint: &'a super::super::Endpoint,
    pub(super) adapter: &'a TargetAdapter,
    tls: Option<TlsConnector>,
    scheme: &'static str,
    pub(super) headers: header::HeaderMap,
}

impl<'a> Target<'a> {
    pub(super) fn new(
        endpoint: &'a super::super::Endpoint,
        protocol: TargetProtocol,
        settings: &'a TargetSettings,
        trust: &'a str,
        source: Option<SocketAddr>,
    ) -> Result<Self> {
        let (scheme, secure) = match protocol {
            TargetProtocol::Http => ("http", false),
            TargetProtocol::Https => ("https", true),
            TargetProtocol::Ws => ("ws", false),
            TargetProtocol::Wss => ("wss", true),
            _ => anyhow::bail!("目标不是 HTTP 或 WebSocket"),
        };
        let adapter = settings
            .target_adapter
            .as_ref()
            .context("缺少目标请求格式")?;
        let tls = if secure {
            let mut roots =
                RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            for certificate in tunnel_pki::certificates(trust)? {
                roots.add(certificate)?;
            }
            let tls = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
            Some(TlsConnector::from(Arc::new(tls)))
        } else {
            None
        };
        Ok(Self {
            endpoint,
            adapter,
            tls,
            scheme,
            headers: http_headers::resolve(
                &adapter.request_headers,
                &header::HeaderMap::new(),
                source,
            )?,
        })
    }

    pub(super) async fn stream(&self) -> Result<Box<dyn Io>> {
        timeout(OPEN_TIMEOUT, async {
            let tcp = self.endpoint.connect_tcp().await?;
            let Some(connector) = &self.tls else {
                return Ok(Box::new(tcp) as Box<dyn Io>);
            };
            let name = ServerName::try_from(self.endpoint.host()?.trim_end_matches('.').to_owned())
                .context("HTTPS 或 WSS 目标主机名无效")?;
            let stream = connector.connect(name, tcp).await?;
            Ok::<Box<dyn Io>, anyhow::Error>(Box::new(stream))
        })
        .await?
    }

    pub(super) fn url(&self) -> String {
        format!(
            "{}://{}{}",
            self.scheme,
            self.endpoint.authority(),
            self.adapter.path
        )
    }

    pub(super) async fn http(
        &self,
        mut socket: Socket,
        kind: InputKind,
        idle: Duration,
    ) -> Result<()> {
        wire::send(&mut socket, &Response::Ready).await?;
        let (mut out, input) = wire::split(socket);
        let mut input = Messages::new(input, kind);
        while let Ok(value) = timeout(idle, input.next()).await {
            let Some(payload) = value? else { break };
            let reply = timeout(IO_TIMEOUT, self.request(payload)).await??;
            messages::send(&mut out, kind, &reply).await?;
        }
        messages::finish(&mut out, kind).await
    }

    async fn request(&self, bytes: Bytes) -> Result<Bytes> {
        let request = self.encode_request(bytes)?;
        let stream = self.stream().await?;
        let (mut sender, driver) = http1::Builder::new()
            .max_headers(64)
            .max_buf_size(MAX_UDP)
            .handshake(TokioIo::new(stream))
            .await?;
        let _driver = AbortDriver(tokio::spawn(driver));
        let reply = sender.send_request(request).await?;
        ensure!(
            reply.status() != StatusCode::SWITCHING_PROTOCOLS,
            "HTTP 目标返回了意外的协议升级"
        );
        Ok(to_bytes(Body::new(reply.into_body()), MAX_UDP).await?)
    }

    fn encode_request(&self, bytes: Bytes) -> Result<Request<Body>> {
        let mut path = self.adapter.path.clone();
        let mut request = Request::builder()
            .method(self.adapter.method.parse::<Method>()?)
            .header(
                header::HOST,
                HeaderValue::from_str(self.endpoint.authority())?,
            )
            .header(header::CONNECTION, "close");
        let key = self.adapter.key.as_deref().unwrap_or_default();
        let body = match self.adapter.encoding {
            TargetEncoding::Raw => {
                request = request.header(header::CONTENT_TYPE, "application/octet-stream");
                Body::from(bytes)
            }
            TargetEncoding::Query => {
                path.push(if path.contains('?') { '&' } else { '?' });
                path.push_str(&urlencoded(key, &bytes));
                ensure!(path.len() <= 16 * 1024, "目标 HTTP 查询字符串超长");
                Body::empty()
            }
            TargetEncoding::Json => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                let body = serde_json::json!({ (key): URL_SAFE_NO_PAD.encode(bytes) });
                Body::from(serde_json::to_vec(&body)?)
            }
            TargetEncoding::Form => {
                request = request.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
                Body::from(urlencoded(key, &bytes))
            }
            TargetEncoding::Multipart => {
                let boundary = uuid::Uuid::new_v4().simple().to_string();
                request = request.header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                );
                let mut body = format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                )
                .into_bytes();
                body.extend_from_slice(&bytes);
                body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
                Body::from(body)
            }
        };
        let mut request = request.uri(path.parse::<Uri>()?).body(body)?;
        http_headers::apply(request.headers_mut(), self.headers.clone());
        Ok(request)
    }
}

fn urlencoded(key: &str, bytes: &[u8]) -> String {
    format!("{key}={}", percent_encode(bytes, NON_ALPHANUMERIC))
}

struct AbortDriver(JoinHandle<Result<(), hyper::Error>>);

impl Drop for AbortDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}
