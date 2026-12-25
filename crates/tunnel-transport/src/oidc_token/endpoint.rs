//! 使用 HTTPS 客户端凭据流程获取短期访问令牌，按有效期合并并发刷新

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Uri, body::Bytes, header};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    fs::File,
    io::AsyncReadExt,
    net::TcpStream,
    sync::{Mutex, OnceCell},
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use zeroize::Zeroizing;

static CLIENT: OnceCell<Client> = OnceCell::const_new();
const MAX_FILE_BYTES: u64 = 64 * 1024;
const MAX_RESPONSE_BYTES: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    token_endpoint: String,
    client_id: String,
    client_secret_file: PathBuf,
    scope: Option<String>,
    resource: Option<String>,
    ca_file: Option<PathBuf>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: u64,
}

struct Cached {
    token: HeaderValue,
    refresh_at: Instant,
}

struct Client {
    uri: Uri,
    request_body: Bytes,
    client_id: String,
    secret: PathBuf,
    tls: TlsConnector,
    cache: Mutex<Option<Cached>>,
}

pub(super) async fn access(config: PathBuf) -> Result<HeaderValue> {
    let client = CLIENT.get_or_try_init(|| Client::load(&config)).await?;
    client.access().await
}

impl Client {
    async fn load(path: &Path) -> Result<Self> {
        let data = read_input(path).await.context("读取 OIDC 客户端配置")?;
        let config: Settings = serde_json::from_slice(&data).context("解析 OIDC 客户端配置")?;
        let uri: Uri = config.token_endpoint.parse().context("OIDC 令牌端点无效")?;
        ensure!(
            uri.scheme_str() == Some("https")
                && uri
                    .authority()
                    .is_some_and(|value| !value.as_str().contains('@')),
            "OIDC 令牌端点须为 HTTPS 地址"
        );
        ensure!(
            (1..=1024).contains(&config.client_id.len()),
            "OIDC 客户端标识长度无效"
        );
        let parent = path.parent().context("OIDC 客户端配置路径无效")?;
        let tls = if let Some(ca) = config.ca_file {
            let contents = read_input(&parent.join(ca)).await?;
            tunnel_pki::client_tls(std::str::from_utf8(&contents)?, None)?
        } else {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth()
        };
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "client_credentials");
        if let Some(scope) = config.scope {
            form.append_pair("scope", &scope);
        }
        if let Some(resource) = config.resource {
            form.append_pair("resource", &resource);
        }
        Ok(Self {
            uri,
            request_body: Bytes::from(form.finish()),
            client_id: config.client_id,
            secret: parent.join(config.client_secret_file),
            tls: TlsConnector::from(Arc::new(tls)),
            cache: Mutex::new(None),
        })
    }

    async fn access(&self) -> Result<HeaderValue> {
        let mut cache = self.cache.lock().await;
        if let Some(token) = cache
            .as_ref()
            .filter(|token| Instant::now() < token.refresh_at)
        {
            return Ok(token.token.clone());
        }
        let loaded = timeout(Duration::from_secs(6), self.request())
            .await
            .context("OIDC 令牌请求超时")??;
        let value = loaded.token.clone();
        *cache = Some(loaded);
        Ok(value)
    }

    async fn request(&self) -> Result<Cached> {
        let started = Instant::now();
        let authority = self.uri.authority().context("OIDC 令牌端点未指定主机")?;
        let host = authority.host().trim_matches(['[', ']']);
        let server = ServerName::try_from(host.to_owned())?;
        let secret = read_input(&self.secret)
            .await
            .context("读取 OIDC 客户端密钥")?;
        let secret = std::str::from_utf8(&secret)?.trim_end_matches(['\r', '\n']);
        ensure!(
            (1..=4096).contains(&secret.len()),
            "OIDC 客户端密钥长度无效"
        );
        let encoded_secret = Zeroizing::new(encode(secret));
        let credentials = Zeroizing::new(format!(
            "{}:{}",
            encode(&self.client_id),
            encoded_secret.as_str()
        ));
        let encoded = Zeroizing::new(STANDARD.encode(credentials.as_bytes()));
        let authorization = Zeroizing::new(format!("Basic {}", encoded.as_str()));
        let mut authorization_header = HeaderValue::from_str(authorization.as_str())?;
        authorization_header.set_sensitive(true);
        let tcp = TcpStream::connect((host, authority.port_u16().unwrap_or(443))).await?;
        let secured = self
            .tls
            .connect(server, tcp)
            .await
            .context("验证 OIDC 令牌端点 TLS")?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(secured)).await?;
        let handle = tokio::spawn(connection);
        let _connection = AbortConnection(handle);
        let request = Request::post(
            self.uri
                .path_and_query()
                .map_or("/", |value| value.as_str()),
        )
        .header(header::HOST, authority.as_str())
        .header(header::AUTHORIZATION, authorization_header)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .header(header::CONNECTION, "close")
        .body(Full::new(self.request_body.clone()))?;
        let response = sender.send_request(request).await?;
        ensure!(
            response.status().is_success(),
            "OIDC 端点返回 HTTP {}",
            response.status()
        );
        let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|_| anyhow::anyhow!("OIDC 令牌响应超出上限或未完整接收"))?
            .to_bytes();
        let reply: TokenResponse =
            serde_json::from_slice(&body).map_err(|_| anyhow::anyhow!("OIDC 令牌响应格式无效"))?;
        let token = Zeroizing::new(reply.access_token);
        ensure!(
            reply.token_type.eq_ignore_ascii_case("bearer") && reply.expires_in > 0,
            "OIDC 令牌类型或有效期无效"
        );
        let ttl = reply.expires_in.min(3600);
        Ok(Cached {
            token: super::header(token.as_str())?,
            refresh_at: started + Duration::from_secs(ttl - (ttl / 5).min(30)),
        })
    }
}

struct AbortConnection(tokio::task::JoinHandle<Result<(), hyper::Error>>);

impl Drop for AbortConnection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn read_input(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::new());
    File::open(path)
        .await?
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut data)
        .await?;
    ensure!(data.len() as u64 <= MAX_FILE_BYTES, "OIDC 配置文件超出上限");
    Ok(data)
}

fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}
