//! 通过主机 TCP 监听访问固定的本地 Unix 流套接字

use anyhow::Result;
use std::path::Path;
use tokio::net::TcpListener;

#[cfg(unix)]
use super::valid_listener;

pub struct UnixDomainSocket {
    #[cfg(unix)]
    path: std::path::PathBuf,
}

#[cfg(unix)]
impl UnixDomainSocket {
    /// 检查路径长度及现有目标类型，允许本地服务稍后创建套接字
    pub fn prepare(path: &Path) -> Result<Self> {
        use anyhow::{Context, ensure};
        use std::{io::ErrorKind, os::unix::fs::FileTypeExt};

        ensure!(path.file_name().is_some(), "Unix 套接字路径必须包含文件名");
        std::os::unix::net::SocketAddr::from_pathname(path).context("Unix 套接字路径无效")?;
        match std::fs::symlink_metadata(path) {
            Ok(metadata) => ensure!(
                metadata.file_type().is_socket(),
                "Unix 套接字路径必须直接指向套接字"
            ),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("检查 Unix 套接字路径"),
        }
        Ok(Self {
            path: path.to_owned(),
        })
    }

    pub async fn serve(self, listener: TcpListener) -> Result<()> {
        use anyhow::ensure;
        use std::{os::unix::fs::FileTypeExt, sync::Arc, time::Duration};
        use tokio::{net::UnixStream, task::JoinSet, time::timeout};

        const MAX_CONNECTIONS: usize = 128;
        let address = listener.local_addr()?;
        ensure!(
            valid_listener(address),
            "Unix 插件监听必须使用非零端口和本机可绑定的单播或通配地址"
        );
        let path = Arc::new(self.path);
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                _ = connections.join_next(), if !connections.is_empty() => {}
                accepted = tunnel_transport::accept_tcp(&listener), if connections.len() < MAX_CONNECTIONS => {
                    let (mut stream, _) = accepted?;
                    let path = path.clone();
                    connections.spawn(async move {
                        let dial = async {
                            let metadata = tokio::fs::symlink_metadata(path.as_ref()).await?;
                            if !metadata.file_type().is_socket() {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput, "目标不是直接的 Unix 套接字",
                                ));
                            }
                            UnixStream::connect(path.as_ref()).await
                        };
                        match timeout(Duration::from_secs(5), dial).await {
                            Ok(Ok(mut socket)) => {
                                // 保留两个方向的半关闭，服务可在读到 EOF 后继续回复
                                let _ = tokio::io::copy_bidirectional(&mut stream, &mut socket).await;
                            }
                            Ok(Err(error)) => tracing::debug!(kind = ?error.kind(), "无法连接本地 Unix 套接字"),
                            Err(_) => tracing::debug!("本地 Unix 套接字连接超时"),
                        }
                    });
                }
            }
        }
    }
}

#[cfg(not(unix))]
impl UnixDomainSocket {
    pub fn prepare(_path: &Path) -> Result<Self> {
        anyhow::bail!("当前平台不支持 unix_domain_socket 插件，请在 Linux 或 macOS 上运行")
    }

    pub async fn serve(self, _listener: TcpListener) -> Result<()> {
        anyhow::bail!("当前平台不支持 unix_domain_socket 插件，请在 Linux 或 macOS 上运行")
    }
}
