//! 内置提供端插件的托管配置

use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf};

/// 设备端可启动的插件类型，文件字段引用本机素材目录
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "type", deny_unknown_fields)]
pub enum Plugin {
    StaticFile {
        listen: SocketAddr,
        local_path: PathBuf,
        #[serde(default)]
        strip_prefix: String,
        #[serde(default)]
        directory_listing: bool,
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
    Socks5 {
        listen: SocketAddr,
        username: String,
        password_file: PathBuf,
        allowed_targets: BTreeMap<String, SocketAddr>,
        #[serde(default)]
        allow_bind: bool,
        #[serde(default)]
        allow_udp: bool,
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

/// 将路径分别锚定到普通文件、敏感材料或 Unix 套接字目录
#[derive(Clone, Copy)]
pub enum AssetArea {
    Public,
    Secret,
    Socket,
}

impl AssetArea {
    /// 返回对应的本机素材子目录名
    pub fn directory(self) -> &'static str {
        match self {
            Self::Public => "files",
            Self::Secret => "secrets",
            Self::Socket => "sockets",
        }
    }
}

impl Plugin {
    /// 借用插件配置中的全部素材路径及其所属目录，跳过缺省项
    pub fn assets(&self) -> impl Iterator<Item = (AssetArea, &PathBuf)> {
        use AssetArea::{Public, Secret, Socket};
        let entries = match self {
            Self::StaticFile {
                local_path,
                http_password_file,
                ..
            } => [
                Some((Public, local_path)),
                http_password_file.as_ref().map(|path| (Secret, path)),
                None,
            ],
            Self::UnixDomainSocket { unix_path, .. } => [Some((Socket, unix_path)), None, None],
            Self::HttpProxy {
                http_password_file, ..
            }
            | Self::Socks5 {
                password_file: http_password_file,
                ..
            } => [Some((Secret, http_password_file)), None, None],
            Self::Http2http { .. } => [None, None, None],
            Self::Http2https { tls_ca_file, .. } => [Some((Secret, tls_ca_file)), None, None],
            Self::Https2http {
                tls_cert_file,
                tls_key_file,
                ..
            }
            | Self::Tls2raw {
                tls_cert_file,
                tls_key_file,
                ..
            } => [
                Some((Secret, tls_cert_file)),
                Some((Secret, tls_key_file)),
                None,
            ],
            Self::Https2https {
                tls_cert_file,
                tls_key_file,
                tls_ca_file,
                ..
            } => [
                Some((Secret, tls_cert_file)),
                Some((Secret, tls_key_file)),
                Some((Secret, tls_ca_file)),
            ],
        };
        entries.into_iter().flatten()
    }

    /// 借用各项素材路径供本机解析器原位替换，每个路径只产出一次
    pub fn assets_mut(&mut self) -> impl Iterator<Item = (AssetArea, &mut PathBuf)> {
        use AssetArea::{Public, Secret, Socket};
        let entries = match self {
            Self::StaticFile {
                local_path,
                http_password_file,
                ..
            } => [
                Some((Public, local_path)),
                http_password_file.as_mut().map(|path| (Secret, path)),
                None,
            ],
            Self::UnixDomainSocket { unix_path, .. } => [Some((Socket, unix_path)), None, None],
            Self::HttpProxy {
                http_password_file, ..
            }
            | Self::Socks5 {
                password_file: http_password_file,
                ..
            } => [Some((Secret, http_password_file)), None, None],
            Self::Http2http { .. } => [None, None, None],
            Self::Http2https { tls_ca_file, .. } => [Some((Secret, tls_ca_file)), None, None],
            Self::Https2http {
                tls_cert_file,
                tls_key_file,
                ..
            }
            | Self::Tls2raw {
                tls_cert_file,
                tls_key_file,
                ..
            } => [
                Some((Secret, tls_cert_file)),
                Some((Secret, tls_key_file)),
                None,
            ],
            Self::Https2https {
                tls_cert_file,
                tls_key_file,
                tls_ca_file,
                ..
            } => [
                Some((Secret, tls_cert_file)),
                Some((Secret, tls_key_file)),
                Some((Secret, tls_ca_file)),
            ],
        };
        entries.into_iter().flatten()
    }

    /// 返回各插件统一使用的本机绑定地址
    pub fn listen(&self) -> SocketAddr {
        match self {
            Self::StaticFile { listen, .. }
            | Self::UnixDomainSocket { listen, .. }
            | Self::HttpProxy { listen, .. }
            | Self::Socks5 { listen, .. }
            | Self::Http2http { listen, .. }
            | Self::Http2https { listen, .. }
            | Self::Https2http { listen, .. }
            | Self::Https2https { listen, .. }
            | Self::Tls2raw { listen, .. } => *listen,
        }
    }

    /// 枚举显式上游和代理许可列表中的目标，并将映射地址规范为 IPv4
    pub fn upstreams(&self) -> impl Iterator<Item = SocketAddr> + '_ {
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
            }
            | Self::Socks5 {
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
