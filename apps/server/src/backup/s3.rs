//! 在指定桶和前缀内流式上传、下载与清理备份。

pub(super) mod addressing;
mod transfer;

use anyhow::{Result, anyhow, ensure};
use futures_util::StreamExt;
use object_store::{
    ClientOptions, Error, ObjectStoreExt, RetryConfig,
    aws::{AmazonS3, AmazonS3Builder},
    client::{HttpClient, HttpConnector},
    path::Path as Key,
};
use serde::{Deserialize, Serialize};
use std::{future::Future, net::IpAddr, path::Path, time::Duration};
use url::Url;
use zeroize::Zeroizing;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// 备份记录使用的 S3 目标、对象前缀及连接凭据
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    #[serde(default)]
    pub prefix: String,
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    #[serde(default)]
    pub path_style: bool,
}

/// 面向已校验的桶和对象前缀的归档对象存储
#[derive(Clone)]
pub(super) struct Store {
    client: AmazonS3,
    prefix: Option<Key>,
}

impl Store {
    /// 校验 S3 配置并构造只访问所选服务端点的连接
    pub(super) fn new(config: &Config) -> Result<Self> {
        let (endpoint, allow_http, path_style) = config.endpoint()?;
        validate_token(&config.access_key_id, 128, "S3 Access Key ID")?;
        validate_token(&config.secret_access_key, 256, "S3 Secret Access Key")?;
        ensure!(
            (1..=63).contains(&config.region.len())
                && config
                    .region
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
            "S3 区域格式无效"
        );
        let prefix = parse_prefix(&config.prefix)?;
        let client = AmazonS3Builder::new()
            .with_region(&config.region)
            .with_bucket_name(&config.bucket)
            .with_endpoint(endpoint)
            .with_access_key_id(&config.access_key_id)
            .with_secret_access_key(config.secret_access_key.as_str())
            .with_virtual_hosted_style_request(!path_style)
            .with_disable_bulk_delete(true)
            .with_allow_http(allow_http)
            .with_http_connector(DirectConnector { allow_http })
            .with_retry(RetryConfig {
                max_retries: 2,
                retry_timeout: Duration::from_secs(45),
                ..Default::default()
            })
            .build()
            .map_err(|error| storage_error("初始化", error))?;
        Ok(Self { client, prefix })
    }

    /// 流式上传一个本地归档文件
    pub(super) async fn put(&self, name: &str, source: &Path) -> Result<()> {
        transfer::put(&self.client, &self.key(name)?, source).await
    }

    /// 按索引中记录的大小，将远端归档写入受控暂存文件
    pub(super) async fn get(
        &self,
        name: &str,
        destination: &Path,
        expected_size: u64,
    ) -> Result<()> {
        transfer::get(&self.client, &self.key(name)?, destination, expected_size).await
    }

    /// 按完整对象键读取冷恢复归档，只使用下载接口。
    pub(super) async fn get_restore_object(
        &self,
        key: &str,
        destination: &Path,
        expected_size: Option<u64>,
        version: Option<&str>,
    ) -> Result<u64> {
        ensure!(
            !key.starts_with('/') && !key.contains("//"),
            "冷恢复对象键无效"
        );
        let (prefix, name) = key.rsplit_once('/').unwrap_or(("", key));
        ensure!(
            name.ends_with(".tar.gz") && valid_segment(name) && name.len() <= 256,
            "冷恢复必须指定有效的 .tar.gz 对象键"
        );
        let prefix = parse_prefix(prefix)?;
        if let Some(required) = &self.prefix {
            ensure!(
                prefix.as_ref() == Some(required),
                "归档对象不在只读配置指定的前缀内"
            );
        }
        let key = match prefix {
            Some(prefix) => prefix.join(name),
            None => Key::from(name),
        };
        transfer::get_cold(&self.client, &key, destination, expected_size, version).await
    }

    /// 将合法归档对象作为流返回，并核对对象大小
    pub(super) async fn download(
        &self,
        name: &str,
        expected_size: u64,
    ) -> Result<axum::body::Body> {
        let stream = transfer::download(&self.client, &self.key(name)?, expected_size).await?;
        Ok(axum::body::Body::from_stream(stream))
    }

    /// 按受控前缀移除归档对象
    pub(super) async fn delete(&self, name: &str) -> Result<()> {
        let deleted = tokio::time::timeout(REQUEST_TIMEOUT, self.client.delete(&self.key(name)?))
            .await
            .map_err(|_| anyhow!("S3 删除请求超时"))?;
        match deleted {
            Ok(()) | Err(Error::NotFound { .. }) => Ok(()),
            Err(error) => Err(storage_error("删除", error)),
        }
    }

    /// 以临时对象检查写入、读取和清理权限
    pub(super) async fn test(&self) -> Result<()> {
        const PAYLOAD: &[u8] = b"tunnel backup storage probe";
        let name = format!(".tunnel-probe-{}", tunnel_pki::random_secret());
        let key = self.key(&name)?;
        let mut probe = Probe {
            store: self.clone(),
            name: Some(name),
        };
        let uploaded = request(
            "测试上传",
            REQUEST_TIMEOUT,
            self.client.put(&key, PAYLOAD.into()),
        )
        .await;
        let result = match uploaded {
            Ok(_) => self.test_read(&key, PAYLOAD).await,
            Err(error) => Err(error),
        };
        let deleted = probe.cleanup().await;
        result.and(deleted)
    }

    async fn test_read(&self, key: &Key, expected: &[u8]) -> Result<()> {
        let object = request("测试下载", REQUEST_TIMEOUT, self.client.get(key)).await?;
        ensure!(
            object.meta.size == expected.len() as u64,
            "S3 测试对象大小与写入不符"
        );
        let mut stream = object.into_stream();
        let mut remaining = expected;
        while let Some(chunk) = tokio::time::timeout(REQUEST_TIMEOUT, stream.next())
            .await
            .map_err(|_| anyhow!("S3 测试下载超时"))?
        {
            let chunk = chunk.map_err(|error| storage_error("测试下载", error))?;
            remaining = remaining
                .strip_prefix(chunk.as_ref())
                .ok_or_else(|| anyhow!("S3 测试对象内容与写入不符"))?;
        }
        ensure!(remaining.is_empty(), "S3 测试对象读取不完整");
        Ok(())
    }

    fn key(&self, name: &str) -> Result<Key> {
        ensure!(
            valid_segment(name) && name.len() <= 256,
            "S3 备份对象名无效"
        );
        Ok(match &self.prefix {
            Some(prefix) => prefix.clone().join(name),
            None => Key::from(name),
        })
    }
}

struct Probe {
    store: Store,
    name: Option<String>,
}

impl Probe {
    async fn cleanup(&mut self) -> Result<()> {
        let Some(name) = self.name.as_deref() else {
            return Ok(());
        };
        let result = self.store.delete(name).await;
        self.name.take();
        result
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        if let Some(name) = self.name.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let store = self.store.clone();
            runtime.spawn(async move {
                let _ = store.delete(&name).await;
            });
        }
    }
}

#[derive(Debug)]
struct DirectConnector {
    allow_http: bool,
}

impl HttpConnector for DirectConnector {
    fn connect(&self, _options: &ClientOptions) -> object_store::Result<HttpClient> {
        // 备份内容只发送至配置的对象端点，禁止跳转和系统代理转发。
        let client = reqwest::Client::builder()
            .https_only(!self.allow_http)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|error| Error::Generic {
                store: "S3",
                source: Box::new(error),
            })?;
        Ok(HttpClient::new(client))
    }
}

impl Config {
    fn endpoint(&self) -> Result<(String, bool, bool)> {
        validate_bucket(&self.bucket)?;
        let mut endpoint = Url::parse(&self.endpoint).map_err(|_| anyhow!("S3 端点地址无效"))?;
        ensure!(
            self.endpoint.len() <= 512
                && endpoint.username().is_empty()
                && endpoint.password().is_none()
                && endpoint.query().is_none()
                && endpoint.fragment().is_none()
                && endpoint.path() == "/",
            "S3 端点须为不含凭据、路径或查询参数的服务地址"
        );
        let host = endpoint
            .host_str()
            .ok_or_else(|| anyhow!("S3 端点缺少主机名"))?;
        let ip = host.trim_matches(['[', ']']).parse::<IpAddr>().ok();
        let path_style = addressing::path_style(&self.endpoint, &self.bucket, self.path_style);
        let allow_http = endpoint.scheme() == "http"
            && path_style
            && ip.is_some_and(|address| address.is_loopback());
        ensure!(
            endpoint.scheme() == "https" || allow_http,
            "S3 端点须使用 HTTPS，本机回环 IP 可以使用路径风格 HTTP"
        );
        if !path_style {
            ensure!(ip.is_none(), "S3 IP 端点须启用路径风格");
            let bucket_prefix = format!("{}.", self.bucket);
            if !host.starts_with(&bucket_prefix) {
                let hostname = format!("{bucket_prefix}{host}");
                endpoint
                    .set_host(Some(&hostname))
                    .map_err(|_| anyhow!("S3 桶域名无效"))?;
            }
        }
        Ok((
            endpoint.as_str().trim_end_matches('/').to_owned(),
            allow_http,
            path_style,
        ))
    }
}

fn validate_bucket(bucket: &str) -> Result<()> {
    ensure!(
        (3..=63).contains(&bucket.len())
            && bucket.parse::<IpAddr>().is_err()
            && bucket.split('.').all(|part| {
                part.as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                    && part
                        .as_bytes()
                        .last()
                        .is_some_and(u8::is_ascii_alphanumeric)
                    && part.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            }),
        "S3 桶名称格式无效"
    );
    Ok(())
}

fn validate_token(token: &str, limit: usize, label: &str) -> Result<()> {
    ensure!(
        !token.is_empty()
            && token.len() <= limit
            && token.bytes().all(|byte| byte.is_ascii_graphic()),
        "{label} 格式无效"
    );
    Ok(())
}

fn parse_prefix(prefix: &str) -> Result<Option<Key>> {
    let prefix = prefix.trim_end_matches('/');
    if prefix.is_empty() {
        return Ok(None);
    }
    ensure!(
        prefix.len() <= 512 && prefix.split('/').all(valid_segment),
        "S3 前缀须由字母、数字、点、下划线、短横线和正斜杠组成"
    );
    Ok(Some(Key::from(prefix)))
}

fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && !matches!(segment, "." | "..")
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn storage_error(operation: &str, error: Error) -> anyhow::Error {
    // 响应和底层错误可能包含请求详情，向调用者只返回固定原因。
    let reason = match error {
        Error::NotFound { .. } => "对象或桶不存在",
        Error::Unauthenticated { .. } => "认证失败",
        Error::PermissionDenied { .. } => "访问被拒绝",
        Error::AlreadyExists { .. } | Error::Precondition { .. } => "对象状态已变化",
        Error::NotSupported { .. } | Error::NotImplemented { .. } => "端点不支持此操作",
        _ => "端点请求失败",
    };
    anyhow!("S3 {operation}失败：{reason}")
}

async fn request<T>(
    operation: &str,
    timeout: Duration,
    future: impl Future<Output = object_store::Result<T>>,
) -> Result<T> {
    tokio::time::timeout(timeout, future)
        .await
        .map_err(|_| anyhow!("S3 {operation}请求超时"))?
        .map_err(|error| storage_error(operation, error))
}
