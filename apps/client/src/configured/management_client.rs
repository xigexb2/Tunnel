//! 本地运维命令通过认证后的回环 HTTP 调用执行

use super::{read_token, validate_admin};
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::{net::SocketAddr, path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub async fn call(
    admin: SocketAddr,
    token_file: &Path,
    method: &str,
    route: &str,
) -> Result<Value> {
    validate_admin(admin)?;
    let token = read_token(token_file).await?;
    let request = format!(
        "{method} {route} HTTP/1.1\r\nHost: {admin}\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    timeout(Duration::from_secs(10), async {
        let mut stream = TcpStream::connect(admin)
            .await
            .context("连接客户端本地管理入口")?;
        stream.write_all(request.as_bytes()).await?;
        let mut data = String::new();
        stream.take(512 * 1024).read_to_string(&mut data).await?;
        let (head, body) = data.split_once("\r\n\r\n").context("客户端管理响应无效")?;
        let status = head.split_whitespace().nth(1).unwrap_or_default();
        let response: Value = serde_json::from_str(body).context("解析客户端管理响应")?;
        if status != "200" {
            bail!(
                "{}",
                response
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("客户端管理请求失败")
            );
        }
        Ok(response)
    })
    .await
    .context("客户端管理请求超时")?
}
