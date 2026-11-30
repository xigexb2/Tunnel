//! 通过本机管理 API 执行可审计的自动化操作。

use anyhow::{Context, Result, bail, ensure};
use clap::{Args as ClapArgs, Subcommand};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{io::AsyncReadExt, net::TcpStream, time::timeout};
use zeroize::Zeroizing;

const REQUEST_LIMIT: usize = 256 * 1024;
const RESPONSE_LIMIT: usize = 8 * 1024 * 1024;

#[derive(ClapArgs)]
pub(super) struct Args {
    /// 本机管理监听地址
    #[arg(long, default_value = "127.0.0.1:8443")]
    address: SocketAddr,
    /// 项目服务账号凭据文件
    #[arg(long)]
    token_file: PathBuf,
    #[command(subcommand)]
    operation: Operation,
}

#[derive(Subcommand)]
enum Operation {
    /// 读取网关及当前项目状态
    Status,
    /// 列出当前项目设备
    Devices,
    /// 列出当前项目映射与生效版本
    Mappings,
    /// 启用映射并返回生效操作编号
    Enable { path: String },
    /// 停止映射并撤销存量转发授权
    Disable { path: String },
    /// 从 JSON 文件提交带期望版本的映射变更
    Apply {
        #[arg(long)]
        file: PathBuf,
    },
    /// 查询映射变更的生效进度
    #[command(name = "operation")]
    ChangeStatus { id: String },
}

pub(super) async fn execute(args: Args) -> Result<()> {
    ensure!(
        args.address.ip().is_loopback() && args.address.port() != 0,
        "管理 CLI 需要具体的回环监听地址"
    );
    let token = Zeroizing::new(
        read_text(&args.token_file, 1024)
            .await
            .context("读取服务账号凭据失败")?,
    );
    let token = token.trim();
    ensure!(
        token.len() == 43
            && token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte)),
        "服务账号凭据格式无效"
    );
    let (method, path, payload) = operation(args.operation).await?;
    let auth = Zeroizing::new(format!("Bearer {token}"));
    let mut headers =
        header::HeaderValue::from_str(auth.as_str()).context("服务账号凭据格式无效")?;
    headers.set_sensitive(true);
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, args.address.to_string())
        .header(header::AUTHORIZATION, headers)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONNECTION, "close")
        .header("x-xigexb-request", "1")
        .body(Full::new(payload))?;
    let result = timeout(Duration::from_secs(12), request_json(args.address, request))
        .await
        .context("管理请求超时，请查询当前状态后再决定是否重试")??;
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &result)?;
    writeln!(stdout)?;
    Ok(())
}

async fn request_json(address: SocketAddr, request: Request<Full<Bytes>>) -> Result<Value> {
    let socket = TcpStream::connect(address)
        .await
        .context("连接本机管理接口失败")?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(socket)).await?;
    let read = async move {
        let response = sender.send_request(request).await?;
        let status = response.status();
        let body = Limited::new(response.into_body(), RESPONSE_LIMIT)
            .collect()
            .await
            .map_err(|_| anyhow::anyhow!("读取管理响应失败或响应超出大小上限"))?
            .to_bytes();
        if !status.is_success() {
            let error = serde_json::from_slice::<Value>(&body).ok();
            let detail = error
                .as_ref()
                .and_then(|value| value.get("error"))
                .and_then(Value::as_str)
                .unwrap_or("管理接口拒绝了请求");
            bail!("HTTP {}，{detail}", status.as_u16());
        }
        serde_json::from_slice::<Value>(&body).context("管理接口没有返回 JSON")
    };
    let connection = connection.without_shutdown();
    tokio::pin!(read, connection);
    tokio::select! {
        result = &mut read => result,
        result = &mut connection => {
            result.context("管理连接提前关闭")?;
            read.await
        }
    }
}

async fn operation(command: Operation) -> Result<(Method, String, Bytes)> {
    let empty = Bytes::new();
    let endpoint = match command {
        Operation::Status => (Method::GET, "/api/v1/status".into(), empty),
        Operation::Devices => (Method::GET, "/api/v1/devices".into(), empty),
        Operation::Mappings => (Method::GET, "/api/v1/mappings".into(), empty),
        Operation::Enable { path } => toggle(&path, true)?,
        Operation::Disable { path } => toggle(&path, false)?,
        Operation::Apply { file } => {
            let text = read_text(&file, REQUEST_LIMIT)
                .await
                .context("读取映射变更文件失败")?;
            serde_json::from_str::<Value>(&text).context("映射变更文件需要合法 JSON")?;
            (Method::POST, "/api/v1/mapping-changes".into(), text.into())
        }
        Operation::ChangeStatus { id } => {
            ensure!(
                id.len() == 36
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() || byte == b'-'),
                "操作编号格式无效"
            );
            (Method::GET, format!("/api/v1/mapping-changes/{id}"), empty)
        }
    };
    Ok(endpoint)
}

fn toggle(path: &str, enabled: bool) -> Result<(Method, String, Bytes)> {
    ensure!(
        path.len() <= 128
            && path.starts_with('/')
            && path != "/_xigexb"
            && !path.starts_with("/_xigexb/")
            && path[1..].split('/').all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
            }),
        "映射标识必须由斜杠分隔的字母、数字、下划线或连字符组成"
    );
    let body = serde_json::to_vec(&json!({ "enabled": enabled }))?;
    Ok((
        Method::PATCH,
        format!("/api/v1/mappings{path}"),
        body.into(),
    ))
}

async fn read_text(path: &Path, limit: usize) -> Result<String> {
    let file = tokio::fs::File::open(path).await?;
    ensure!(file.metadata().await?.is_file(), "输入需要普通文件");
    let mut text = String::new();
    file.take(limit as u64 + 1)
        .read_to_string(&mut text)
        .await?;
    ensure!(text.len() <= limit, "输入文件超出大小上限");
    Ok(text)
}
