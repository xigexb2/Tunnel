//! 公网 HTTP 入口的 Coraza 请求和响应阶段桥接。

use anyhow::{Result, bail};
use hyper::{HeaderMap, body::Bytes, http::request::Parts};
use std::{net::SocketAddr, sync::Arc};
use tokio::time::{Instant, timeout, timeout_at};
use tunnel_waf::{
    Decision, Engine, Header, Request as WafRequest, Response as WafResponse, WorkerClient,
    WorkerRequest, WorkerResponse,
};

/// 进入上游前保留的有界 HTTP 事务上下文。
pub(super) struct Context {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) protocol: String,
    pub(super) headers: Vec<Header>,
    pub(super) body: Bytes,
    pub(super) remote_addr: String,
    pub(super) remote_port: u16,
    pub(super) server_addr: String,
    pub(super) server_port: u16,
}

impl Context {
    pub(super) fn from_parts(
        parts: &Parts,
        body: Bytes,
        client_addr: SocketAddr,
        server_addr: SocketAddr,
    ) -> Self {
        let headers = parts
            .headers
            .iter()
            .map(|(name, value)| Header {
                name: name.as_str().to_owned(),
                value: String::from_utf8_lossy(value.as_bytes()).into_owned(),
            })
            .collect();
        let path = parts.uri.path_and_query().map_or_else(
            || parts.uri.path().to_owned(),
            |value| value.as_str().to_owned(),
        );
        Self {
            method: parts.method.as_str().to_owned(),
            path,
            protocol: "HTTP/1.1".to_owned(),
            headers,
            body,
            remote_addr: client_addr.ip().to_string(),
            remote_port: client_addr.port(),
            server_addr: server_addr.ip().to_string(),
            server_port: server_addr.port(),
        }
    }
}

pub(super) async fn inspect_request(
    context: &Context,
    deadline: Instant,
    waf: Option<Arc<Engine>>,
    worker: Option<Arc<WorkerClient>>,
) -> Result<Decision> {
    let mut decision = None;
    if let Some(worker) = worker {
        let request = worker_request(context, None);
        match timeout_at(deadline, worker.inspect(request)).await {
            Err(_) => bail!("WAF worker 请求检查超时"),
            Ok(Ok(value)) => decision = Some(Decision::from(value)),
            Ok(Err(error)) if worker.fail_open() => {
                tracing::warn!(%error, path = %context.path, "WAF worker 不可用，回退本地引擎");
            }
            Ok(Err(error)) => bail!("WAF worker 不可用且已启用故障关闭：{error}"),
        }
    }
    if decision.is_none()
        && let Some(engine) = waf
    {
        decision = Some(inspect_local(engine, context, None).await?);
    }
    Ok(decision.unwrap_or(Decision::Allow))
}

pub(super) async fn inspect_response(
    context: &Context,
    status: u16,
    headers: &[Header],
    body: &Bytes,
    deadline: Instant,
    waf: Option<Arc<Engine>>,
    worker: Option<Arc<WorkerClient>>,
) -> Result<Decision> {
    let response = WafResponse {
        status,
        protocol: "HTTP/1.1",
        headers,
        body,
    };
    let mut decision = None;
    if let Some(worker) = worker {
        let request = worker_request(context, Some(&response));
        match timeout_at(deadline, worker.inspect(request)).await {
            Err(_) => bail!("WAF worker 响应检查超时"),
            Ok(Ok(value)) => decision = Some(Decision::from(value)),
            Ok(Err(error)) if worker.fail_open() => {
                tracing::warn!(%error, "WAF worker 响应检查失败，回退本地引擎");
            }
            Ok(Err(error)) => bail!("WAF worker 响应检查失败且已启用故障关闭：{error}"),
        }
    }
    if decision.is_none()
        && let Some(engine) = waf
    {
        decision = Some(inspect_local(engine, context, Some(response)).await?);
    }
    Ok(decision.unwrap_or(Decision::Allow))
}

fn worker_request(context: &Context, response: Option<&WafResponse<'_>>) -> WorkerRequest {
    WorkerRequest {
        method: context.method.clone(),
        path: context.path.clone(),
        protocol: context.protocol.clone(),
        headers: context.headers.clone(),
        body: context.body.to_vec(),
        remote_addr: Some(context.remote_addr.clone()),
        remote_port: Some(context.remote_port),
        server_addr: Some(context.server_addr.clone()),
        server_port: Some(context.server_port),
        response: response.map(|value| WorkerResponse {
            status: value.status,
            protocol: value.protocol.to_owned(),
            headers: value.headers.to_vec(),
            body: value.body.to_vec(),
        }),
    }
}

async fn inspect_local(
    engine: Arc<Engine>,
    context: &Context,
    response: Option<WafResponse<'_>>,
) -> Result<Decision> {
    let method = context.method.clone();
    let path = context.path.clone();
    let protocol = context.protocol.clone();
    let headers = context.headers.clone();
    let body = context.body.clone();
    let remote_addr = context.remote_addr.clone();
    let remote_port = context.remote_port;
    let server_addr = context.server_addr.clone();
    let server_port = context.server_port;
    let response = response.map(|value| {
        (
            value.status,
            value.protocol.to_owned(),
            value.headers.to_vec(),
            value.body.to_vec(),
        )
    });
    let result = timeout(
        engine.limits().timeout(),
        tokio::task::spawn_blocking(move || {
            let response = response.as_ref().map(|value| WafResponse {
                status: value.0,
                protocol: &value.1,
                headers: &value.2,
                body: &value.3,
            });
            engine.inspect(WafRequest {
                method: &method,
                path: &path,
                protocol: &protocol,
                headers: &headers,
                body: &body,
                remote_addr: Some(&remote_addr),
                remote_port: Some(remote_port),
                server_addr: Some(&server_addr),
                server_port: Some(server_port),
                response,
            })
        }),
    )
    .await
    .map_err(|_| anyhow::anyhow!("WAF 本地检查超时"))?
    .map_err(|error| anyhow::anyhow!("WAF 本地检查任务失败：{error}"))?;
    result
}

pub(super) fn response_headers(headers: &HeaderMap) -> Vec<Header> {
    headers
        .iter()
        .map(|(name, value)| Header {
            name: name.as_str().to_owned(),
            value: String::from_utf8_lossy(value.as_bytes()).into_owned(),
        })
        .collect()
}
