//! 提供端本地插件通过主机监听与工作连接对接

use std::net::SocketAddr;

mod http_proxy;
mod listener_tls;
mod proxy_targets;
mod reverse_http;
mod socks5;
mod static_file;
mod tls_raw;
mod unix_domain_socket;
pub mod virtual_net;

pub use http_proxy::HttpProxy;
pub use reverse_http::{ReverseHttp, ReverseHttpTls, ReverseListenerTls};
pub use socks5::Socks5;
pub use static_file::{StaticFile, StaticFileAuth};
pub use tls_raw::TlsRaw;
pub use unix_domain_socket::UnixDomainSocket;

/// 校验已绑定的设备扩展监听地址，允许具体主机地址和通配地址。
pub(super) fn valid_listener(address: SocketAddr) -> bool {
    let valid_ip = match address.ip() {
        std::net::IpAddr::V4(value) => !value.is_multicast() && !value.is_broadcast(),
        std::net::IpAddr::V6(value) => !value.is_multicast(),
    };
    address.port() != 0 && valid_ip
}
