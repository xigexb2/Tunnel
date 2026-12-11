//! 通过独占的本地套接字接收可信反向代理的管理请求。

use anyhow::{Context, Result, bail, ensure};
use axum::{Router, body::Body, extract::Request};
use hyper::service::service_fn;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
};
use std::{
    fs::{self, File, Metadata, Permissions},
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    net::{UnixListener, UnixStream},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use tunnel_management::{AdminCookiePolicy, AdminProxySocket};

const SOCKET_DIRECTORY: &str = "/run/xigexb-tunnel";
const SOCKET_MODE: u32 = 0o660;
const MAX_CONNECTIONS: usize = 1024;

/// 持有为外部可信代理接入的本地管理套接字及其清理状态
pub(super) struct Listener {
    socket: UnixListener,
    _path: SocketPath,
}

struct SocketPath {
    path: PathBuf,
    identity: (u64, u64),
    _directory: File,
}

impl Listener {
    /// 仅在受控代理端点已配置时开启本地监听
    pub(super) async fn bind_if_provisioned() -> Result<Option<Self>> {
        let parent = Path::new(SOCKET_DIRECTORY);
        let metadata = match fs::symlink_metadata(parent) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("检查管理反向代理套接字目录"),
        };
        ensure!(
            metadata.is_dir() && metadata.mode() & 0o027 == 0,
            "管理反向代理套接字目录不得允许组写入或其他用户访问"
        );
        let directory = File::open(parent).context("打开管理反向代理套接字目录")?;
        ensure!(
            identity(&directory.metadata()?) == identity(&metadata),
            "管理反向代理套接字目录已被替换"
        );
        // 锁定目录直至监听退出，使重启时的遗留文件检查与绑定串行执行。
        directory
            .try_lock()
            .context("管理反向代理套接字目录正在使用")?;
        let path = parent.join("admin.sock");
        remove_stale(&path).await?;
        let socket = UnixListener::bind(&path)
            .with_context(|| format!("绑定管理反向代理套接字 {}", path.display()))?;
        let managed = SocketPath {
            identity: identity(&fs::symlink_metadata(&path)?),
            path,
            _directory: directory,
        };
        fs::set_permissions(&managed.path, Permissions::from_mode(SOCKET_MODE))
            .context("设置管理反向代理套接字权限")?;
        Ok(Some(Self {
            socket,
            _path: managed,
        }))
    }

    /// 在本地可信代理套接字上提供管理路由
    pub(super) async fn run(self, router: Router, shutdown: CancellationToken) -> Result<()> {
        let mut http = Builder::new(TokioExecutor::new());
        http.http1()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(30));
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = connections.join_next(), if !connections.is_empty() => {},
                incoming = self.socket.accept(), if connections.len() < MAX_CONNECTIONS => {
                    let (stream, _) = match incoming {
                        Ok(connection) => connection,
                        Err(error) if matches!(error.kind(), ErrorKind::ConnectionAborted | ErrorKind::Interrupted) => continue,
                        Err(error) => {
                            tracing::warn!(%error, "接收管理反向代理连接失败");
                            sleep(Duration::from_secs(1)).await;
                            continue;
                        }
                    };
                    let router = router.clone();
                    let connection = http.serve_connection_with_upgrades(
                        TokioIo::new(stream),
                        service_fn(move |request| router.clone().oneshot(proxy_request(request.map(Body::new)))),
                    ).into_owned();
                    let shutdown = shutdown.clone();
                    connections.spawn(async move {
                        let mut connection = std::pin::pin!(connection);
                        let result = tokio::select! {
                            result = &mut connection => result,
                            _ = shutdown.cancelled() => {
                                connection.as_mut().graceful_shutdown();
                                connection.await
                            }
                        };
                        if let Err(error) = result {
                            tracing::debug!(%error, "管理反向代理连接已关闭");
                        }
                    });
                },
            }
        }
        while connections.join_next().await.is_some() {}
        Ok(())
    }
}

fn proxy_request(mut request: Request) -> Request {
    request.extensions_mut().insert(AdminProxySocket);
    let secure = AdminProxySocket::uses_https(&request);
    request
        .extensions_mut()
        .insert(AdminCookiePolicy::new(secure));
    request
}

async fn remove_stale(path: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("检查管理反向代理套接字路径"),
    };
    ensure!(
        metadata.file_type().is_socket(),
        "管理反向代理套接字路径已被其他文件占用"
    );
    match timeout(Duration::from_secs(1), UnixStream::connect(path)).await {
        Ok(Err(error)) if error.kind() == ErrorKind::ConnectionRefused => {
            ensure!(
                same_socket(path, identity(&metadata)),
                "管理反向代理套接字已被替换"
            );
            fs::remove_file(path).context("清理上次退出遗留的管理反向代理套接字")?;
        }
        _ => bail!("管理反向代理套接字正在使用或状态无法确认"),
    }
    Ok(())
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        if same_socket(&self.path, self.identity) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn identity(metadata: &Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

fn same_socket(path: &Path, expected: (u64, u64)) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|metadata| metadata.file_type().is_socket() && identity(&metadata) == expected)
}
