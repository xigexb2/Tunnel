//! 加载并校验提供端插件配置

use anyhow::{Context, Result, ensure};
use std::{
    collections::HashSet,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use tokio::{net::TcpListener, task::JoinSet};
use tunnel_client_runtime::plugins::{
    HttpProxy, ReverseHttp, Socks5, StaticFile, StaticFileAuth, TlsRaw, UnixDomainSocket,
};

#[path = "plugins/paths.rs"]
mod paths;
#[path = "plugins/reverse.rs"]
mod reverse;

const MAX_PLUGINS: usize = 16;

pub use tunnel_protocol::device_extensions::Plugin;

/// 已加载凭据和参数、待绑定本地监听的提供端插件
pub enum PreparedPlugin {
    StaticFile(StaticFile),
    UnixDomainSocket(UnixDomainSocket),
    HttpProxy(HttpProxy),
    Socks5(Socks5),
    ReverseHttp(ReverseHttp),
    TlsRaw(TlsRaw),
}

impl PreparedPlugin {
    async fn serve(self, listener: TcpListener) -> Result<()> {
        match self {
            Self::StaticFile(plugin) => plugin.serve(listener).await,
            Self::UnixDomainSocket(plugin) => plugin.serve(listener).await,
            Self::HttpProxy(plugin) => plugin.serve(listener).await,
            Self::Socks5(plugin) => plugin.serve(listener).await,
            Self::ReverseHttp(plugin) => plugin.serve(listener).await,
            Self::TlsRaw(plugin) => plugin.serve(listener).await,
        }
    }
}

/// 尚未接管套接字的一组提供端插件与监听地址
#[derive(Default)]
pub struct Plugins(Vec<(SocketAddr, PreparedPlugin)>);

impl Plugins {
    /// 先校验所有插件地址和受保护素材，再允许接管套接字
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
        let mut addresses = Vec::new();
        for plugin in plugins.iter_mut() {
            let listen = plugin.listen();
            tunnel_protocol::device_extensions::validate_listener(listen)?;
            ensure!(
                addresses.iter().all(|other| {
                    !tunnel_protocol::device_extensions::listener_conflicts(*other, listen)
                }) && visitors
                    .iter()
                    .filter(|(protocol, _)| *protocol == "tcp")
                    .all(|(_, other)| {
                        !tunnel_protocol::device_extensions::listener_conflicts(*other, listen)
                    }),
                "插件 TCP 监听地址 {listen} 已使用"
            );
            addresses.push(listen);
            paths::resolve_paths(plugin, base);
        }
        for plugin in plugins.iter() {
            for upstream in plugin.upstreams() {
                ensure!(
                    addresses.iter().all(|listen| {
                        !tunnel_protocol::device_extensions::listener_conflicts(*listen, upstream)
                    }) && visitors
                        .iter()
                        .filter(|(protocol, _)| *protocol == "tcp")
                        .all(|(_, listen)| {
                            !tunnel_protocol::device_extensions::listener_conflicts(
                                *listen, upstream,
                            )
                        }),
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
        let protected = paths::protected_files(plugins, protected)?;
        let mut result = Vec::with_capacity(plugins.len());
        for plugin in plugins {
            let Plugin::StaticFile {
                local_path,
                strip_prefix,
                directory_listing,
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
                    Plugin::Socks5 {
                        username,
                        password_file,
                        allowed_targets,
                        allow_bind,
                        allow_udp,
                        ..
                    } => PreparedPlugin::Socks5(
                        Socks5::prepare(username, password_file, allowed_targets)?
                            .with_commands(*allow_bind, *allow_udp),
                    ),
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
                .with_context(|| format!("静态插件 {listen} 配置无效"))?
                .with_directory_listing(*directory_listing);
            result.push((listen, PreparedPlugin::StaticFile(file)));
        }
        Ok(Self(result))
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

    /// 将已绑定的监听转交扩展监督任务，退出时随任务集回收
    pub fn spawn(bound: Vec<(TcpListener, PreparedPlugin)>, jobs: &mut JoinSet<Result<()>>) {
        for (listener, file) in bound {
            jobs.spawn(file.serve(listener));
        }
    }
}
