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
    HttpProxy, ReverseHttp, StaticFile, StaticFileAuth, TlsRaw, UnixDomainSocket,
};

mod reverse;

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
    HttpProxy {
        listen: SocketAddr,
        http_user: String,
        http_password_file: PathBuf,
        allowed_targets: BTreeMap<String, SocketAddr>,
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
    Https2https {
        listen: SocketAddr,
        upstream: SocketAddr,
        tls_cert_file: PathBuf,
        tls_key_file: PathBuf,
        tls_server_name: String,
        tls_ca_file: PathBuf,
        rewrite_host: Option<String>,
        #[serde(default)]
        request_headers: BTreeMap<String, String>,
    },
    Tls2raw {
        listen: SocketAddr,
        upstream: SocketAddr,
        tls_cert_file: PathBuf,
        tls_key_file: PathBuf,
    },
}

impl Plugin {
    fn listen(&self) -> SocketAddr {
        match self {
            Self::StaticFile { listen, .. }
            | Self::UnixDomainSocket { listen, .. }
            | Self::HttpProxy { listen, .. }
            | Self::Http2http { listen, .. }
            | Self::Http2https { listen, .. }
            | Self::Https2http { listen, .. }
            | Self::Https2https { listen, .. }
            | Self::Tls2raw { listen, .. } => *listen,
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
            Self::HttpProxy {
                http_password_file, ..
            } => {
                *http_password_file = base.join(&*http_password_file);
            }
            Self::Http2https { tls_ca_file, .. } => *tls_ca_file = base.join(&*tls_ca_file),
            Self::Https2http {
                tls_cert_file,
                tls_key_file,
                ..
            }
            | Self::Tls2raw {
                tls_cert_file,
                tls_key_file,
                ..
            } => {
                *tls_cert_file = base.join(&*tls_cert_file);
                *tls_key_file = base.join(&*tls_key_file);
            }
            Self::Https2https {
                tls_cert_file,
                tls_key_file,
                tls_ca_file,
                ..
            } => {
                *tls_cert_file = base.join(&*tls_cert_file);
                *tls_key_file = base.join(&*tls_key_file);
                *tls_ca_file = base.join(&*tls_ca_file);
            }
            Self::Http2http { .. } => {}
        }
    }

    fn upstreams(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        let single = match self {
            Self::Http2http { upstream, .. }
            | Self::Http2https { upstream, .. }
            | Self::Https2http { upstream, .. }
            | Self::Https2https { upstream, .. }
            | Self::Tls2raw { upstream, .. } => Some(*upstream),
            _ => None,
        };
        let allowed = match self {
            Self::HttpProxy {
                allowed_targets, ..
            } => Some(allowed_targets),
            _ => None,
        };
        single
            .into_iter()
            .chain(allowed.into_iter().flat_map(BTreeMap::values).copied())
            .map(|address| SocketAddr::new(address.ip().to_canonical(), address.port()))
    }
}

pub enum PreparedPlugin {
    StaticFile(StaticFile),
    UnixDomainSocket(UnixDomainSocket),
    HttpProxy(HttpProxy),
    ReverseHttp(ReverseHttp),
    TlsRaw(TlsRaw),
}

impl PreparedPlugin {
    async fn serve(self, listener: TcpListener) -> Result<()> {
        match self {
            Self::StaticFile(plugin) => plugin.serve(listener).await,
            Self::UnixDomainSocket(plugin) => plugin.serve(listener).await,
            Self::HttpProxy(plugin) => plugin.serve(listener).await,
            Self::ReverseHttp(plugin) => plugin.serve(listener).await,
            Self::TlsRaw(plugin) => plugin.serve(listener).await,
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
            for upstream in plugin.upstreams() {
                ensure!(
                    !addresses.contains(&upstream) && !visitors.contains(&("tcp", upstream)),
                    "本地插件不能把其他插件或访问者监听端口作为上游"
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
                }
                | Plugin::HttpProxy {
                    http_password_file: path,
                    ..
                } => {
                    protected.push(path.canonicalize().context("解析 HTTP 插件密码文件")?);
                }
                Plugin::Https2http { tls_key_file, .. }
                | Plugin::Https2https { tls_key_file, .. }
                | Plugin::Tls2raw { tls_key_file, .. } => {
                    protected.push(
                        tls_key_file
                            .canonicalize()
                            .context("解析 TLS 插件私钥文件")?,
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
                    Plugin::HttpProxy {
                        http_user,
                        http_password_file,
                        allowed_targets,
                        ..
                    } => PreparedPlugin::HttpProxy(HttpProxy::prepare(
                        http_user,
                        http_password_file,
                        allowed_targets,
                    )?),
                    Plugin::Tls2raw {
                        upstream,
                        tls_cert_file,
                        tls_key_file,
                        ..
                    } => PreparedPlugin::TlsRaw(TlsRaw::prepare(
                        *upstream,
                        tls_cert_file,
                        tls_key_file,
                    )?),
                    Plugin::Http2http { .. }
                    | Plugin::Http2https { .. }
                    | Plugin::Https2http { .. }
                    | Plugin::Https2https { .. } => {
                        PreparedPlugin::ReverseHttp(reverse::prepare(plugin)?)
                    }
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
