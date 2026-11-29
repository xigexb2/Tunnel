//! 加载并校验提供端插件配置

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashSet},
    net::SocketAddr,
    path::{Path, PathBuf},
};
use tokio::{net::TcpListener, task::JoinSet};
use tunnel_client_runtime::plugins::{
    ReverseHttp, ReverseHttpTls, ReverseListenerTls, StaticFile, StaticFileAuth, UnixDomainSocket,
};

const MAX_PLUGINS: usize = 16;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "type", deny_unknown_fields)]
pub enum Plugin {
    StaticFile {
        listen: SocketAddr,
        local_path: PathBuf,
        #[serde(default)]
        strip_prefix: String,
        http_user: Option<String>,
        http_password_file: Option<PathBuf>,
    },
    UnixDomainSocket {
        listen: SocketAddr,
        unix_path: PathBuf,
    },
    Http2http {
        listen: SocketAddr,
        upstream: SocketAddr,
        rewrite_host: Option<String>,
        #[serde(default)]
        request_headers: BTreeMap<String, String>,
    },
    Http2https {
        listen: SocketAddr,
        upstream: SocketAddr,
        tls_server_name: String,
        tls_ca_file: PathBuf,
        rewrite_host: Option<String>,
        #[serde(default)]
        request_headers: BTreeMap<String, String>,
    },
    Https2http {
        listen: SocketAddr,
        upstream: SocketAddr,
        tls_cert_file: PathBuf,
        tls_key_file: PathBuf,
        rewrite_host: Option<String>,
        #[serde(default)]
        request_headers: BTreeMap<String, String>,
    },
}

impl Plugin {
    fn listen(&self) -> SocketAddr {
        match self {
            Self::StaticFile { listen, .. }
            | Self::UnixDomainSocket { listen, .. }
            | Self::Http2http { listen, .. }
            | Self::Http2https { listen, .. }
            | Self::Https2http { listen, .. } => *listen,
        }
    }

    fn resolve_paths(&mut self, base: &Path) {
        match self {
            Self::StaticFile {
                local_path,
                http_password_file,
                ..
            } => {
                *local_path = base.join(&*local_path);
                if let Some(path) = http_password_file {
                    *path = base.join(&*path);
                }
            }
            Self::UnixDomainSocket { unix_path, .. } => *unix_path = base.join(&*unix_path),
            Self::Http2https { tls_ca_file, .. } => *tls_ca_file = base.join(&*tls_ca_file),
            Self::Https2http {
                tls_cert_file,
                tls_key_file,
                ..
            } => {
                *tls_cert_file = base.join(&*tls_cert_file);
                *tls_key_file = base.join(&*tls_key_file);
            }
            Self::Http2http { .. } => {}
        }
    }

    fn upstream(&self) -> Option<SocketAddr> {
        match self {
            Self::Http2http { upstream, .. }
            | Self::Http2https { upstream, .. }
            | Self::Https2http { upstream, .. } => Some(SocketAddr::new(
                upstream.ip().to_canonical(),
                upstream.port(),
            )),
            _ => None,
        }
    }
}

pub enum PreparedPlugin {
    StaticFile(StaticFile),
    UnixDomainSocket(UnixDomainSocket),
    ReverseHttp(ReverseHttp),
}

impl PreparedPlugin {
    async fn serve(self, listener: TcpListener) -> Result<()> {
        match self {
            Self::StaticFile(plugin) => plugin.serve(listener).await,
            Self::UnixDomainSocket(plugin) => plugin.serve(listener).await,
            Self::ReverseHttp(plugin) => plugin.serve(listener).await,
        }
    }
}

#[derive(Default)]
pub struct Plugins(Vec<(SocketAddr, PreparedPlugin)>);

impl Plugins {
    pub async fn prepare(
        plugins: &mut [Plugin],
        base: &Path,
        visitors: &HashSet<(&'static str, SocketAddr)>,
        protected: &[PathBuf],
    ) -> Result<Self> {
        ensure!(
            plugins.len() <= MAX_PLUGINS,
            "本地插件不能超过 {MAX_PLUGINS} 个"
        );
        let mut addresses = HashSet::new();
        for plugin in plugins.iter_mut() {
            let listen = plugin.listen();
            ensure!(
                listen.ip().is_loopback() && listen.port() != 0,
                "插件仅允许监听非零回环端口"
            );
            ensure!(
                addresses.insert(listen) && !visitors.contains(&("tcp", listen)),
                "插件 TCP 监听地址 {listen} 已使用"
            );
            plugin.resolve_paths(base);
        }
        for plugin in plugins.iter() {
            if let Some(upstream) = plugin.upstream() {
                ensure!(
                    !addresses.contains(&upstream) && !visitors.contains(&("tcp", upstream)),
                    "HTTP 插件不能把其他插件或访问者监听端口作为上游"
                );
            }
        }
        if plugins.is_empty() {
            return Ok(Self(Vec::new()));
        }
        let plugins = plugins.to_vec();
        let protected = protected.to_vec();
        tokio::task::spawn_blocking(move || Self::open(&plugins, &protected)).await?
    }

    fn open(plugins: &[Plugin], protected: &[PathBuf]) -> Result<Self> {
        let mut protected: Vec<PathBuf> = protected
            .iter()
            .filter_map(|path| path.canonicalize().ok())
            .collect();
        for plugin in plugins {
            match plugin {
                Plugin::StaticFile {
                    http_password_file: Some(path),
                    ..
                } => {
                    protected.push(path.canonicalize().context("解析静态插件密码文件")?);
                }
                Plugin::Https2http { tls_key_file, .. } => {
                    protected.push(
                        tls_key_file
                            .canonicalize()
                            .context("解析 HTTPS 插件私钥文件")?,
                    );
                }
                _ => {}
            }
        }
        let mut result = Vec::with_capacity(plugins.len());
        for plugin in plugins {
            let Plugin::StaticFile {
                local_path,
                strip_prefix,
                http_user,
                http_password_file,
                ..
            } = plugin
            else {
                let prepared = match plugin {
                    Plugin::UnixDomainSocket { unix_path, .. } => {
                        PreparedPlugin::UnixDomainSocket(UnixDomainSocket::prepare(unix_path)?)
                    }
                    Plugin::Http2http {
                        upstream,
                        rewrite_host,
                        request_headers,
                        ..
                    } => PreparedPlugin::ReverseHttp(ReverseHttp::prepare(
                        *upstream,
                        None,
                        rewrite_host.as_deref(),
                        request_headers,
                    )?),
                    Plugin::Http2https {
                        upstream,
                        tls_server_name,
                        tls_ca_file,
                        rewrite_host,
                        request_headers,
                        ..
                    } => {
                        let tls = ReverseHttpTls {
                            server_name: tls_server_name,
                            ca_file: tls_ca_file,
                        };
                        PreparedPlugin::ReverseHttp(ReverseHttp::prepare(
                            *upstream,
                            Some(tls),
                            rewrite_host.as_deref(),
                            request_headers,
                        )?)
                    }
                    Plugin::Https2http {
                        upstream,
                        tls_cert_file,
                        tls_key_file,
                        rewrite_host,
                        request_headers,
                        ..
                    } => PreparedPlugin::ReverseHttp(
                        ReverseHttp::prepare(
                            *upstream,
                            None,
                            rewrite_host.as_deref(),
                            request_headers,
                        )?
                        .with_listener_tls(ReverseListenerTls {
                            certificate_file: tls_cert_file,
                            key_file: tls_key_file,
                        })?,
                    ),
                    Plugin::StaticFile { .. } => unreachable!("已在当前分支处理静态插件"),
                };
                result.push((plugin.listen(), prepared));
                continue;
            };
            ensure!(
                http_user.is_some() == http_password_file.is_some(),
                "静态插件需要同时设置 HTTP 用户和密码文件"
            );
            let root = local_path
                .canonicalize()
                .context("解析静态插件发布根目录")?;
            ensure!(
                protected.iter().all(|path| !path.starts_with(&root)),
                "静态插件发布目录不得包含设备身份或凭据文件"
            );
            let auth = http_user.as_deref().zip(http_password_file.as_deref()).map(
                |(user, password_file)| StaticFileAuth {
                    user,
                    password_file,
                },
            );
            let listen = plugin.listen();
            let file = StaticFile::prepare(&root, strip_prefix, auth)
                .with_context(|| format!("静态插件 {listen} 配置无效"))?;
            result.push((listen, PreparedPlugin::StaticFile(file)));
        }
        Ok(Self(result))
    }

    pub fn addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.0.iter().map(|(listen, _)| *listen)
    }

    /// 所有监听成功后才允许客户端上线
    pub async fn bind(self) -> Result<Vec<(TcpListener, PreparedPlugin)>> {
        let mut bound = Vec::with_capacity(self.0.len());
        for (address, file) in self.0 {
            let listener = TcpListener::bind(address)
                .await
                .with_context(|| format!("绑定本地插件 {address}"))?;
            bound.push((listener, file));
        }
        Ok(bound)
    }

    pub async fn serve(bound: Vec<(TcpListener, PreparedPlugin)>) -> Result<()> {
        if bound.is_empty() {
            return std::future::pending().await;
        }
        let mut jobs = JoinSet::new();
        for (listener, file) in bound {
            jobs.spawn(file.serve(listener));
        }
        // 任一监听退出时主动结束客户端，避免对服务端报告插件仍可用
        jobs.join_next().await.context("本地插件任务意外退出")??
    }
}
