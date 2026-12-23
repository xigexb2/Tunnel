//! 在已授权的目标连接上通过 Pingora 双向流式传输，升级后保留预读数据。
use super::{
    MAX_BUFFER, MAX_HEADERS, ProxyError, ProxyResponse, RouteAccess,
    body::{BODY_IDLE_LIMIT, collect_response_body, response_body, response_body_error_status},
    empty, error_response, headers, rules,
    upstream::Upstream,
    waf::{
        Context as WafContext, inspect_response, response_headers as waf_response_headers,
        start as start_waf,
    },
    websocket::Switched,
};
use crate::public_ingress::{origin_tls, work::PublicStream};
use anyhow::{Context, Result, bail, ensure};
use http_body_util::BodyExt;
use http_body_util::{Full, Limited};
use hyper::{
    HeaderMap, Request, Response, StatusCode,
    body::{Body, Bytes},
    header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderValue, TRANSFER_ENCODING, UPGRADE},
    upgrade::OnUpgrade,
};
use pingora_core::protocols::http::v1::client::HttpSession;
use pingora_http::{RequestHeader, ResponseHeader};
use std::{net::SocketAddr, sync::Arc};
use std::{sync::Mutex, time::Duration};
use tokio::time::{Instant, timeout, timeout_at};
use tunnel_storage::PublicRouteConfig;
use tunnel_waf::{Decision, Engine};

fn limit(config: &PublicRouteConfig) -> Option<u64> {
    config
        .web_proxy
        .as_ref()?
        .client_max_body_size
        .filter(|n| *n > 0)
}

/// 将有界响应读取失败映射为可观测的 HTTP 状态，避免把超时误报为 413。
pub(super) fn connection_deadline(config: &PublicRouteConfig) -> Instant {
    Instant::now()
        + config
            .web_proxy
            .as_ref()
            .and_then(|options| options.connect_timeout_ms)
            .map(Duration::from_millis)
            .unwrap_or(Duration::from_secs(30))
}

pub(super) fn reject<B: Body>(
    request: &Request<B>,
    config: &PublicRouteConfig,
    upgrade: bool,
) -> Option<ProxyResponse> {
    if !upgrade && (config.target.starts_with("ws://") || config.target.starts_with("wss://")) {
        let mut response = error_response(StatusCode::UPGRADE_REQUIRED);
        response
            .headers_mut()
            .insert(UPGRADE, HeaderValue::from_static("websocket"));
        return Some(response);
    }
    if limit(config).is_some_and(|max| {
        request.body().size_hint().lower() > max
            || request
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
                .is_some_and(|n| n > max)
    }) {
        return Some(error_response(StatusCode::PAYLOAD_TOO_LARGE));
    }
    None
}

pub(super) async fn forward<B>(
    work: PublicStream,
    request: Request<B>,
    config: &PublicRouteConfig,
    response_headers: HeaderMap,
    frontend_upgrade: Option<(OnUpgrade, String)>,
    switched: Option<&Mutex<Option<Switched>>>,
    deadline: Instant,
    client_addr: SocketAddr,
    server_addr: SocketAddr,
    waf: Option<Arc<Engine>>,
) -> Result<ProxyResponse>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<ProxyError>,
{
    if waf.is_some() {
        let (parts, body) = request.into_parts();
        let route_limit = limit(config).map(|value| usize::try_from(value).unwrap_or(usize::MAX));
        let max_body_bytes = [
            route_limit,
            waf.as_ref().map(|engine| engine.limits().max_body_bytes),
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(64 * 1024 * 1024);
        let collected =
            match timeout_at(deadline, Limited::new(body, max_body_bytes).collect()).await {
                Err(_) => return Ok(error_response(StatusCode::GATEWAY_TIMEOUT)),
                Ok(Ok(collected)) => collected.to_bytes(),
                Ok(Err(error)) => {
                    tracing::debug!(%error, "WAF 请求体超过预算或读取失败");
                    return Ok(error_response(StatusCode::PAYLOAD_TOO_LARGE));
                }
            };
        let waf_context =
            WafContext::from_parts(&parts, collected.clone(), client_addr, server_addr);
        let body = Full::new(collected)
            .map_err(|never| match never {})
            .boxed_unsync();
        return forward_inner(
            work,
            Request::from_parts(parts, body),
            config,
            response_headers,
            frontend_upgrade,
            switched,
            deadline,
            Some(waf_context),
            waf,
        )
        .await;
    }
    forward_inner(
        work,
        request,
        config,
        response_headers,
        frontend_upgrade,
        switched,
        deadline,
        None,
        waf,
    )
    .await
}

async fn forward_inner<B>(
    mut work: PublicStream,
    mut request: Request<B>,
    config: &PublicRouteConfig,
    response_headers: HeaderMap,
    frontend_upgrade: Option<(OnUpgrade, String)>,
    switched: Option<&Mutex<Option<Switched>>>,
    deadline: Instant,
    waf_context: Option<WafContext>,
    waf: Option<Arc<Engine>>,
) -> Result<ProxyResponse>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<ProxyError>,
{
    let mut waf_session = match (waf.as_deref(), waf_context.as_ref()) {
        // ModSecurity 规则执行是同步 CPU 工作，放到 Tokio 的阻塞配额，
        // 避免恶意 SecLang 或大请求占用异步 worker。事务仍由当前请求持有，
        // 后续响应阶段可以继续复用同一个 TX 状态。
        (Some(engine), Some(context)) => {
            Some(tokio::task::block_in_place(|| start_waf(engine, context))?)
        }
        _ => None,
    };
    if let Some(session) = waf_session.as_mut() {
        let decision = match session.request_decision() {
            Ok(decision) => decision,
            Err(error) => {
                tracing::error!(%error, path = %request.uri().path(), "WAF 请求检查超过预算");
                return Ok(error_response(StatusCode::SERVICE_UNAVAILABLE));
            }
        };
        match decision {
            Decision::Block(findings) => {
                session.finish();
                tracing::warn!(path = %request.uri().path(), findings = ?findings, "WAF 已阻断公网请求");
                return Ok(error_response(StatusCode::FORBIDDEN));
            }
            Decision::Detect(findings) => {
                tracing::info!(path = %request.uri().path(), findings = ?findings, "WAF 检测到公网请求风险");
            }
            Decision::Allow => {}
        }
    }
    rules::request(&mut request, config, work.origin())?;
    let hook_headers = work.take_hook_headers();
    config
        .registered_hook_headers
        .apply_request(request.headers_mut())?;
    hook_headers.apply_request(request.headers_mut())?;
    let mut revoked = work.revocation();
    let task = work.take_work_task();
    let options = config.web_proxy.as_ref();
    let read = options
        .and_then(|o| o.read_timeout_ms)
        .map(Duration::from_millis)
        .unwrap_or(BODY_IDLE_LIMIT);
    let send = options
        .and_then(|o| o.send_timeout_ms)
        .map(Duration::from_millis)
        .unwrap_or(BODY_IDLE_LIMIT);
    let socket = tokio::select! {
        biased;
        _=revoked.changed()=>bail!("回源连接已撤销"),
        result=timeout_at(deadline,origin_tls::connect(work,config))=>match result{
            Ok(socket)=>socket?,
            Err(_)=>return Ok(error_response(StatusCode::GATEWAY_TIMEOUT)),
        }
    };
    let io = Upstream::new(socket);
    let writer = frontend_upgrade.as_ref().map(|_| io.clone());
    let mut session = Box::new(HttpSession::new(Box::new(io)));
    let response = tokio::select! {
        biased;
        _=revoked.changed()=>bail!("HTTP 路由授权已撤销"),
        result=exchange(&mut session,request,limit(config),read,send)=>result?,
    };
    let mut response = match response {
        Ok(header) => Response::from_parts((*header).into(), empty()),
        Err(status) => return Ok(error_response(status)),
    };
    let upgrade = response.status() == StatusCode::SWITCHING_PROTOCOLS;
    let pending_upgrade = if upgrade {
        let (frontend, expected) = frontend_upgrade.context("请求未授权连接升级")?;
        ensure!(
            session.was_upgraded() && headers::is_websocket(response.headers())?,
            "目标返回未协商的升级协议"
        );
        let mut accept = response.headers().get_all("sec-websocket-accept").iter();
        ensure!(
            accept.next().is_some_and(|value| value == &expected) && accept.next().is_none(),
            "目标未确认 WebSocket 握手"
        );
        Some(frontend)
    } else {
        None
    };
    // 先验证原始握手，再完成全部响应头处理，避免失败的响应提前接管连接。
    rules::response(response.headers_mut(), config)?;
    headers::prepare_response(response.headers_mut(), upgrade, response_headers)?;
    config
        .registered_hook_headers
        .apply_response(response.headers_mut())?;
    hook_headers.apply_response(response.headers_mut())?;
    let streaming_response = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("text/event-stream"))
        });
    let buffered_response = if pending_upgrade.is_none() && waf.is_some() && !streaming_response {
        let max_body_bytes = waf
            .as_ref()
            .map(|engine| engine.limits().max_body_bytes)
            .unwrap_or(64 * 1024 * 1024);
        match collect_response_body(&mut session, &mut revoked, read, max_body_bytes).await {
            Ok(body) => Some(body),
            Err(error) => {
                tracing::debug!(%error, "WAF 响应体读取失败或超过预算");
                return Ok(error_response(response_body_error_status(&error)));
            }
        }
    } else {
        None
    };
    if let Some(session) = waf_session.as_mut() {
        let body = buffered_response
            .as_ref()
            .map_or_else(Bytes::new, Bytes::clone);
        let response_headers = waf_response_headers(response.headers());
        let decision = match tokio::task::block_in_place(|| {
            inspect_response(
                session,
                response.status().as_u16(),
                &response_headers,
                &body,
            )
        }) {
            Ok(decision) => decision,
            Err(error) => {
                tracing::error!(%error, "WAF 响应检查失败");
                return Ok(error_response(StatusCode::SERVICE_UNAVAILABLE));
            }
        };
        match decision {
            Decision::Block(findings) => {
                tracing::warn!(findings = ?findings, "WAF 已阻断公网响应");
                return Ok(error_response(StatusCode::FORBIDDEN));
            }
            Decision::Detect(findings) => {
                tracing::info!(findings = ?findings, "WAF 检测到公网响应风险");
            }
            Decision::Allow => {}
        }
    }
    if let Some(frontend) = pending_upgrade {
        *switched
            .context("当前协议未启用 WebSocket 升级")?
            .lock()
            .map_err(|_| anyhow::anyhow!("HTTP 升级状态无法使用"))? = Some(Switched::Proxied {
            frontend,
            backend: session,
            writer: writer.context("缺少升级连接写端")?,
            _task: task,
            revoked,
        });
    } else {
        let access = RouteAccess(revoked.clone());
        *response.body_mut() = if let Some(body) = buffered_response {
            if let Some(task) = task {
                task.finish();
            }
            Full::new(body)
                .map_err(|never| match never {})
                .boxed_unsync()
        } else {
            response_body(session, task, revoked, read)
        };
        response.extensions_mut().insert(access);
    }
    Ok(response)
}

/// 上传和等待响应同时进行，源站可以在客户端传完大请求之前返回拒绝响应。
async fn exchange<B>(
    session: &mut HttpSession,
    request: Request<B>,
    limit: Option<u64>,
    read: Duration,
    send: Duration,
) -> Result<Result<Box<ResponseHeader>, StatusCode>>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<ProxyError>,
{
    let (mut parts, body) = request.into_parts();
    let mut sending = !body.is_end_stream();
    if sending && !parts.headers.contains_key(CONTENT_LENGTH) {
        parts
            .headers
            .insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    }
    let header = RequestHeader::from(parts);
    let Ok(result) = timeout(send, session.write_request_header(Box::new(header))).await else {
        return Ok(Err(StatusCode::GATEWAY_TIMEOUT));
    };
    result?;
    let mut body = Box::pin(body);
    let mut uploaded = 0u64;
    let mut interim = 0;
    loop {
        tokio::select! {
            result=timeout(read,session.read_response())=>{
                let Ok(size)=result else {return Ok(Err(StatusCode::GATEWAY_TIMEOUT))};
                ensure!(size?<=MAX_BUFFER,"源站响应头过长");
                let header=session.resp_header().context("源站未返回响应")?;
                ensure!(header.headers.len()<=MAX_HEADERS,"源站响应头过多");
                if header.status==StatusCode::SWITCHING_PROTOCOLS || !header.status.is_informational(){
                    return Ok(Ok(Box::new(header.clone())));
                }
                interim+=1;
                ensure!(interim<=16,"源站中间响应过多");
            },
            frame=body.frame(),if sending=>{
                if let Some(frame)=frame{
                    let frame=frame.map_err(|err|anyhow::Error::from_boxed(err.into()))?;
                    let Ok(bytes)=frame.into_data() else {continue};
                    if bytes.is_empty(){continue;}
                    uploaded=uploaded.saturating_add(bytes.len() as u64);
                    if limit.is_some_and(|max|uploaded>max) {return Ok(Err(StatusCode::PAYLOAD_TOO_LARGE));}
                    let Ok(result)=timeout(send,session.write_body(&bytes)).await else {return Ok(Err(StatusCode::GATEWAY_TIMEOUT));};
                    ensure!(result?==Some(bytes.len()),"源站请求体长度不匹配");
                } else {
                    let Ok(result)=timeout(send,session.finish_body()).await else {return Ok(Err(StatusCode::GATEWAY_TIMEOUT));};
                    result?;
                    sending=false;
                }
            }
        }
    }
}
