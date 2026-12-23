//! HTTP 请求体上传与源站响应头读取。

use super::{MAX_BUFFER, MAX_HEADERS, ProxyError};
use anyhow::{Context, Result, ensure};
use http_body_util::BodyExt;
use hyper::{
    Request, StatusCode,
    body::{Body, Bytes},
    header::{HeaderValue, TRANSFER_ENCODING},
};
use pingora_core::protocols::http::v1::client::HttpSession;
use pingora_http::{RequestHeader, ResponseHeader};
use std::time::Duration;
use tokio::time::timeout;

/// 上传和等待响应同时进行，源站可以在客户端传完大请求之前返回拒绝响应。
pub(super) async fn exchange<B>(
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
    if sending && !parts.headers.contains_key(hyper::header::CONTENT_LENGTH) {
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
