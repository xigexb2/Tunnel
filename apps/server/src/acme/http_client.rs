//! ACME 专用 Rust HTTP 客户端，支持可选系统代理。

use http_body_util::BodyExt;
use instant_acme::{BodyWrapper, BytesResponse, HttpClient};
use std::{future::Future, pin::Pin, time::Duration};

/// 通过 reqwest 发送 instant-acme 请求，代理只作用于 ACME 官方接口。
pub(super) struct AcmeHttpClient {
    client: reqwest::Client,
}

impl AcmeHttpClient {
    pub(super) fn new(proxy: Option<tunnel_management::AcmeProxy>) -> Result<Self, AcmeHttpError> {
        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(90));
        let Some(proxy) = proxy else {
            let client = builder.no_proxy().build().map_err(|_| AcmeHttpError)?;
            return Ok(Self { client });
        };
        let host = if proxy.host.contains(':') && !proxy.host.starts_with('[') {
            format!("[{}]", proxy.host)
        } else {
            proxy.host
        };
        let mut url = url::Url::parse(&format!("{}://{}:{}", proxy.protocol, host, proxy.port))
            .map_err(|_| AcmeHttpError)?;
        if let Some(username) = proxy.username {
            url.set_username(&username).map_err(|_| AcmeHttpError)?;
        }
        if let Some(password) = proxy.password {
            url.set_password(Some(password.as_str()))
                .map_err(|_| AcmeHttpError)?;
        }
        let configured = reqwest::Proxy::all(url.as_str()).map_err(|_| AcmeHttpError)?;
        builder = builder.proxy(configured);
        let client = builder.build().map_err(|_| AcmeHttpError)?;
        Ok(Self { client })
    }
}

#[derive(Debug)]
pub(super) struct AcmeHttpError;

impl std::fmt::Display for AcmeHttpError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ACME HTTP 请求失败")
    }
}

impl std::error::Error for AcmeHttpError {}

impl HttpClient for AcmeHttpClient {
    fn request(
        &self,
        request: http::Request<BodyWrapper<bytes::Bytes>>,
    ) -> Pin<Box<dyn Future<Output = std::result::Result<BytesResponse, instant_acme::Error>> + Send>>
    {
        let client = self.client.clone();
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let body = body
                .collect()
                .await
                .map_err(|_| instant_acme::Error::Other(Box::new(AcmeHttpError)))?
                .to_bytes();
            let method = reqwest::Method::from_bytes(parts.method.as_str().as_bytes())
                .map_err(|_| instant_acme::Error::Other(Box::new(AcmeHttpError)))?;
            let request = client
                .request(method, parts.uri.to_string())
                .headers(parts.headers)
                .body(body);
            let response = request
                .send()
                .await
                .map_err(|_| instant_acme::Error::Other(Box::new(AcmeHttpError)))?;
            let status = response.status();
            let headers = response.headers().clone();
            let body = response
                .bytes()
                .await
                .map_err(|_| instant_acme::Error::Other(Box::new(AcmeHttpError)))?;
            let mut output = http::Response::builder().status(status);
            *output.headers_mut().expect("响应构造器始终包含请求头") = headers;
            let response = output
                .body(BodyWrapper::from(body.to_vec()))
                .map_err(instant_acme::Error::Http)?;
            Ok(BytesResponse::from(response))
        })
    }
}
