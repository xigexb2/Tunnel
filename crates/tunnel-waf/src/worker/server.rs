//! 独立 WAF worker 的本地管道服务端。

use super::{PROTOCOL_VERSION, WorkerCommand, WorkerReply};
#[cfg(any(unix, windows))]
use super::{read_frame, write_frame};
use crate::{Engine, Request, Response};
#[cfg(any(unix, windows))]
use anyhow::Context;
#[cfg(not(any(unix, windows)))]
use anyhow::bail;
use anyhow::{Result, ensure};
#[cfg(any(unix, windows))]
use std::time::Duration;
use std::{path::PathBuf, sync::Arc};
use tokio::sync::{RwLock, Semaphore};
#[cfg(any(unix, windows))]
use tokio::time::timeout;

#[cfg(windows)]
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
#[cfg(windows)]
use tokio::sync::OwnedSemaphorePermit;
#[cfg(unix)]
use tokio::{
    net::{UnixListener, UnixStream},
    sync::OwnedSemaphorePermit,
};

const MAX_CONNECTIONS: usize = 128;
#[cfg(any(unix, windows))]
const CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub struct WorkerServer {
    engine: Arc<RwLock<Engine>>,
    max_frame: usize,
    slots: Arc<Semaphore>,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl WorkerServer {
    pub fn new(engine: Engine, max_frame: usize) -> Result<Self> {
        ensure!(
            (64 * 1024..=64 * 1024 * 1024).contains(&max_frame),
            "WAF worker 帧大小无效"
        );
        Ok(Self {
            engine: Arc::new(RwLock::new(engine)),
            max_frame,
            slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        })
    }

    #[cfg(unix)]
    pub async fn serve_unix(self, path: PathBuf) -> Result<()> {
        let listener = bind_socket(&path).await?;
        restrict_socket(&path)?;
        tracing::info!(socket = %path.display(), "WAF worker 已监听");
        loop {
            let (stream, _) = listener.accept().await?;
            let permit = match self.slots.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    tracing::warn!("WAF worker 并发连接已达上限");
                    continue;
                }
            };
            let server = self.clone();
            tokio::spawn(async move {
                if let Err(error) = server.handle(stream, permit).await {
                    tracing::debug!(%error, "WAF worker 连接处理失败");
                }
            });
        }
    }

    #[cfg(windows)]
    pub async fn serve_unix(self, path: PathBuf) -> Result<()> {
        let pipe_name = path.into_os_string();
        loop {
            let server = ServerOptions::new()
                .max_instances(MAX_CONNECTIONS)
                .create(&pipe_name)
                .with_context(|| format!("创建 WAF worker Named Pipe {pipe_name:?} 失败"))?;
            server.connect().await?;
            let permit = match self.slots.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    tracing::warn!("WAF worker 并发连接已达上限");
                    continue;
                }
            };
            let worker = self.clone();
            tokio::spawn(async move {
                if let Err(error) = worker.handle(server, permit).await {
                    tracing::debug!(%error, "WAF worker Named Pipe 连接处理失败");
                }
            });
        }
    }

    #[cfg(not(any(unix, windows)))]
    pub async fn serve_unix(self, _path: PathBuf) -> Result<()> {
        let _ = self;
        bail!("当前平台不支持 WAF worker 本地管道")
    }

    #[cfg(unix)]
    async fn handle(
        &self,
        mut stream: tokio::net::UnixStream,
        _permit: OwnedSemaphorePermit,
    ) -> Result<()> {
        while let Some(payload) = timeout(
            CONNECTION_IDLE_TIMEOUT,
            read_frame(&mut stream, self.max_frame),
        )
        .await
        .context("WAF worker 客户端空闲超时")??
        {
            let reply = match serde_json::from_slice::<WorkerCommand>(&payload) {
                Ok(command) => self.dispatch(command).await,
                Err(error) => WorkerReply::Error {
                    version: PROTOCOL_VERSION,
                    message: format!("消息格式无效：{error}"),
                },
            };
            write_frame(&mut stream, &reply, self.max_frame).await?;
        }
        Ok(())
    }

    #[cfg(windows)]
    async fn handle(
        &self,
        mut stream: NamedPipeServer,
        _permit: OwnedSemaphorePermit,
    ) -> Result<()> {
        while let Some(payload) = timeout(
            CONNECTION_IDLE_TIMEOUT,
            read_frame(&mut stream, self.max_frame),
        )
        .await
        .context("WAF worker Named Pipe 客户端空闲超时")??
        {
            let reply = match serde_json::from_slice::<WorkerCommand>(&payload) {
                Ok(command) => self.dispatch(command).await,
                Err(error) => WorkerReply::Error {
                    version: PROTOCOL_VERSION,
                    message: format!("消息格式无效：{error}"),
                },
            };
            write_frame(&mut stream, &reply, self.max_frame).await?;
        }
        Ok(())
    }

    async fn dispatch(&self, command: WorkerCommand) -> WorkerReply {
        match command {
            WorkerCommand::Ping { version } => {
                if version != PROTOCOL_VERSION {
                    return version_error(version);
                }
                let policy_digest = self.engine.read().await.policy_digest().to_owned();
                WorkerReply::Pong {
                    version,
                    policy_digest,
                }
            }
            WorkerCommand::Reload {
                version,
                mode,
                limits,
                seclang,
            } => {
                if version != PROTOCOL_VERSION {
                    return version_error(version);
                }
                match Engine::new(mode, limits, seclang) {
                    Ok(engine) => {
                        let policy_digest = engine.policy_digest().to_owned();
                        *self.engine.write().await = engine;
                        WorkerReply::Reloaded {
                            version,
                            policy_digest,
                        }
                    }
                    Err(error) => WorkerReply::Error {
                        version,
                        message: format!("规则无效：{error}"),
                    },
                }
            }
            WorkerCommand::Inspect { version, request } => {
                if version != PROTOCOL_VERSION {
                    return version_error(version);
                }
                let engine = self.engine.read().await.clone();
                let policy_digest = engine.policy_digest().to_owned();
                let result = tokio::task::spawn_blocking(move || {
                    let WorkerRequestParts {
                        method,
                        path,
                        protocol,
                        headers,
                        body,
                        remote_addr,
                        remote_port,
                        server_addr,
                        server_port,
                        response,
                    } = WorkerRequestParts::from(*request);
                    let response = response.as_ref().map(|response| Response {
                        status: response.status,
                        protocol: &response.protocol,
                        headers: &response.headers,
                        body: &response.body,
                    });
                    engine.inspect(Request {
                        method: &method,
                        path: &path,
                        protocol: &protocol,
                        headers: &headers,
                        body: &body,
                        remote_addr: remote_addr.as_deref(),
                        remote_port,
                        server_addr: server_addr.as_deref(),
                        server_port,
                        response,
                    })
                })
                .await;
                let result = match result {
                    Ok(result) => result,
                    Err(error) => {
                        return WorkerReply::Error {
                            version,
                            message: format!("WAF worker 检查任务失败：{error}"),
                        };
                    }
                };
                match result {
                    Ok(decision) => WorkerReply::Decision {
                        version,
                        policy_digest,
                        decision: decision.into(),
                    },
                    Err(error) => WorkerReply::Error {
                        version,
                        message: error.to_string(),
                    },
                }
            }
        }
    }
}

struct WorkerRequestParts {
    method: String,
    path: String,
    protocol: String,
    headers: Vec<crate::Header>,
    body: Vec<u8>,
    remote_addr: Option<String>,
    remote_port: Option<u16>,
    server_addr: Option<String>,
    server_port: Option<u16>,
    response: Option<WorkerResponseParts>,
}

struct WorkerResponseParts {
    status: u16,
    protocol: String,
    headers: Vec<crate::Header>,
    body: Vec<u8>,
}

impl From<super::WorkerRequest> for WorkerRequestParts {
    fn from(request: super::WorkerRequest) -> Self {
        Self {
            method: request.method,
            path: request.path,
            protocol: request.protocol,
            headers: request.headers,
            body: request.body,
            remote_addr: request.remote_addr,
            remote_port: request.remote_port,
            server_addr: request.server_addr,
            server_port: request.server_port,
            response: request.response.map(|response| WorkerResponseParts {
                status: response.status,
                protocol: response.protocol,
                headers: response.headers,
                body: response.body,
            }),
        }
    }
}

impl Clone for WorkerServer {
    fn clone(&self) -> Self {
        Self {
            engine: Arc::clone(&self.engine),
            max_frame: self.max_frame,
            slots: Arc::clone(&self.slots),
        }
    }
}

fn version_error(version: u8) -> WorkerReply {
    WorkerReply::Error {
        version,
        message: format!("协议版本 {version} 不受支持"),
    }
}

#[cfg(unix)]
async fn bind_socket(path: &std::path::Path) -> Result<UnixListener> {
    use std::os::unix::fs::FileTypeExt;

    prepare_socket_parent(path)?;
    match UnixListener::bind(path) {
        Ok(listener) => Ok(listener),
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            // 只有明确得到连接被拒绝时才允许清理，避免误删仍在工作的 worker。
            match timeout(Duration::from_millis(250), UnixStream::connect(path)).await {
                Ok(Ok(_)) => anyhow::bail!("WAF worker Socket 已被活动进程占用"),
                Ok(Err(error))
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                    ) => {}
                Ok(Err(error)) => {
                    return Err(error).with_context(|| {
                        format!("无法确认 WAF worker Socket {} 的状态", path.display())
                    });
                }
                Err(_) => anyhow::bail!("WAF worker Socket 状态探测超时，拒绝清理"),
            }
            let metadata = std::fs::symlink_metadata(path)
                .with_context(|| format!("读取 WAF worker Socket {} 失败", path.display()))?;
            ensure!(
                metadata.file_type().is_socket(),
                "WAF worker 路径不是 Unix Socket，拒绝覆盖"
            );
            std::fs::remove_file(path).context("清理失效的 WAF worker Socket 失败")?;
            UnixListener::bind(path)
                .with_context(|| format!("重新绑定 WAF worker Socket {} 失败", path.display()))
        }
        Err(error) => {
            Err(error).with_context(|| format!("绑定 WAF worker Socket {} 失败", path.display()))
        }
    }
}

#[cfg(unix)]
fn prepare_socket_parent(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        if !parent.exists() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("创建 WAF worker Socket 目录 {} 失败", parent.display())
            })?;
        }
        let metadata = std::fs::symlink_metadata(parent)
            .with_context(|| format!("读取 WAF worker Socket 目录 {} 失败", parent.display()))?;
        ensure!(
            !metadata.file_type().is_symlink() && metadata.file_type().is_dir(),
            "WAF worker Socket 父目录必须是实际目录"
        );
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(unix)]
fn restrict_socket(path: &PathBuf) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}
