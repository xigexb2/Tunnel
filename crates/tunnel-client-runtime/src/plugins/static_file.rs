//! 通过目录句柄提供只读 HTTP 静态文件服务

use anyhow::{Context, Result, ensure};
use axum::body::Body;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions},
};
use hyper::{
    Method, Request, Response, StatusCode,
    body::Incoming,
    header::{self, HeaderMap, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use percent_encoding::percent_decode_str;
use sha2::{Digest, Sha256};
use std::{convert::Infallible, fs, io::Read, path::Path, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio::{io::AsyncReadExt, net::TcpListener, sync::Semaphore, task::JoinSet, time::timeout};
use tokio_util::io::ReaderStream;

const MAX_CONNECTIONS: usize = 64;
const MAX_PATH: usize = 4096;
const MAX_DEPTH: usize = 32;

pub struct StaticFile {
    directory: Dir,
    prefix: String,
    authentication: Option<[u8; 32]>,
    open_slots: Arc<Semaphore>,
}

pub struct StaticFileAuth<'a> {
    pub user: &'a str,
    pub password_file: &'a Path,
}

impl StaticFile {
    /// 以目录句柄固定发布根，只在配置阶段读取认证凭据
    pub fn prepare(path: &Path, prefix: &str, auth: Option<StaticFileAuth<'_>>) -> Result<Self> {
        let prefix = prefix.trim_matches('/');
        ensure!(
            prefix.len() <= 256 && (prefix.is_empty() || prefix.split('/').all(valid_component)),
            "静态插件的路径前缀无效"
        );
        let path = path.canonicalize().context("解析静态插件发布根目录")?;
        let directory =
            Dir::open_ambient_dir(&path, ambient_authority()).context("打开静态插件发布根目录")?;
        let authentication = auth
            .map(|auth| credential_digest(&path, auth))
            .transpose()?;
        let prefix = if prefix.is_empty() {
            "/".to_owned()
        } else {
            format!("/{prefix}/")
        };
        Ok(Self {
            directory,
            prefix,
            authentication,
            open_slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        })
    }

    /// 限制每个插件的并发连接、请求头及连接存续时间
    pub async fn serve(self, listener: TcpListener) -> Result<()> {
        let bound = listener.local_addr()?;
        ensure!(
            bound.ip().is_loopback() && bound.port() != 0,
            "静态插件仅允许非零回环端口"
        );
        let state = Arc::new(self);
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                _ = connections.join_next(), if !connections.is_empty() => {}
                accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                    let (socket, _) = accepted?;
                    let state = state.clone();
                    connections.spawn(async move {
                        let handle = service_fn(move |request| {
                            let state = state.clone();
                            async move { Ok::<_, Infallible>(state.response(request).await) }
                        });
                        let mut server = http1::Builder::new();
                        server
                            .keep_alive(false)
                            .max_headers(64)
                            .max_buf_size(16 * 1024)
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(5));
                        let _ = timeout(Duration::from_secs(60), server.serve_connection(TokioIo::new(socket), handle)).await;
                    });
                }
            }
        }
    }

    async fn response(self: Arc<Self>, request: Request<Incoming>) -> Response<Body> {
        let head = request.method() == Method::HEAD;
        if !head && request.method() != Method::GET {
            let mut response = empty(StatusCode::METHOD_NOT_ALLOWED);
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            return response;
        }
        if !self.authorized(request.headers()) {
            let mut response = empty(StatusCode::UNAUTHORIZED);
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(r#"Basic realm="Static files", charset="UTF-8""#),
            );
            return response;
        }
        let Some(segments) = self.segments(request.uri().path()) else {
            return empty(StatusCode::NOT_FOUND);
        };
        // 文件访问超时后，后台打开操作继续占用许可，直到真正结束
        let Ok(permit) = self.open_slots.clone().try_acquire_owned() else {
            return empty(StatusCode::SERVICE_UNAVAILABLE);
        };
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            self.open(&segments)
        })
        .await;
        let Ok(Some((file, size, mime))) = result else {
            return empty(StatusCode::NOT_FOUND);
        };
        let body = if head {
            Body::empty()
        } else {
            Body::from_stream(ReaderStream::new(
                tokio::fs::File::from_std(file).take(size),
            ))
        };
        let mut response = Response::new(body);
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::try_from(mime.essence_str())
                .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
        );
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }

    fn authorized(&self, headers: &HeaderMap) -> bool {
        let Some(expected) = &self.authentication else {
            return true;
        };
        let Some(value) = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
        else {
            return false;
        };
        let Some((scheme, encoded)) = value.split_once(' ') else {
            return false;
        };
        scheme.eq_ignore_ascii_case("Basic")
            && encoded.len() <= 512
            && STANDARD.decode(encoded).is_ok_and(|raw| {
                let digest: [u8; 32] = Sha256::digest(raw).into();
                bool::from(digest.ct_eq(expected))
            })
    }

    fn segments(&self, path: &str) -> Option<Vec<String>> {
        if path.len() > MAX_PATH {
            return None;
        }
        let relative = path.strip_prefix(&self.prefix)?;
        let mut segments = Vec::new();
        let directory = relative.is_empty() || relative.ends_with('/');
        let relative = relative.strip_suffix('/').unwrap_or(relative);
        if !relative.is_empty() {
            for raw in relative.split('/') {
                let part = percent_decode_str(raw).decode_utf8().ok()?;
                if !valid_component(&part) || segments.len() == MAX_DEPTH {
                    return None;
                }
                segments.push(part.into_owned());
            }
        }
        if directory {
            segments.push("index.html".to_owned());
        }
        Some(segments)
    }

    fn open(&self, segments: &[String]) -> Option<(fs::File, u64, mime_guess::Mime)> {
        let (name, dirs) = segments.split_last()?;
        let mut directory = self.directory.try_clone().ok()?;
        for part in dirs {
            // 逐级拒绝链接，能力目录也限制系统解析的边界
            directory = directory.open_dir_nofollow(part).ok()?;
            #[cfg(windows)]
            if is_reparse_point(&directory.dir_metadata().ok()?) {
                return None;
            }
        }
        let mut options = OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        let file = directory.open_with(name, &options).ok()?;
        let metadata = file.metadata().ok()?;
        #[cfg(windows)]
        if is_reparse_point(&metadata) {
            return None;
        }
        if !metadata.is_file() {
            return None;
        }
        Some((
            file.into_std(),
            metadata.len(),
            mime_guess::from_path(name).first_or_octet_stream(),
        ))
    }
}

fn valid_component(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= 255
        && !part.starts_with('.')
        && !part.ends_with(['.', ' '])
        && !part.chars().any(|character| {
            character.is_control()
                || matches!(
                    character,
                    '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '%'
                )
        })
}

fn credential_digest(root: &Path, auth: StaticFileAuth<'_>) -> Result<[u8; 32]> {
    ensure!(
        !auth.user.is_empty()
            && auth.user.len() <= 64
            && !auth.user.chars().any(|ch| ch == ':' || ch.is_control()),
        "静态插件的 HTTP 用户名无效"
    );
    let path = auth
        .password_file
        .canonicalize()
        .context("解析静态插件密码文件")?;
    ensure!(
        !path.starts_with(root),
        "静态插件密码文件必须位于发布目录外"
    );
    ensure!(path.metadata()?.is_file(), "静态插件密码必须存放在普通文件");
    let mut password = String::new();
    fs::File::open(path)?
        .take(259)
        .read_to_string(&mut password)?;
    let value = password.trim_end_matches(['\r', '\n']);
    ensure!(
        password.len() <= 258
            && !value.is_empty()
            && value.len() <= 256
            && !value.chars().any(char::is_control),
        "静态插件的密码文件格式无效"
    );
    let mut digest = Sha256::new();
    digest.update(auth.user.as_bytes());
    digest.update(b":");
    digest.update(value.as_bytes());
    Ok(digest.finalize().into())
}

#[cfg(windows)]
fn is_reparse_point(metadata: &cap_std::fs::Metadata) -> bool {
    use cap_std::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn empty(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}
