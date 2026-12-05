//! 将 HTTP 反向代理的入口与上游 TLS 配置转换为运行配置

use super::Plugin;
use anyhow::Result;
use tunnel_client_runtime::plugins::{ReverseHttp, ReverseHttpTls, ReverseListenerTls};

/// 把反向 HTTP 插件配置校验并转换为可启动的监听参数
pub(super) fn prepare(plugin: &Plugin) -> Result<ReverseHttp> {
    let (upstream, origin_tls, listener_tls, host, headers) = match plugin {
        Plugin::Http2http {
            upstream,
            rewrite_host,
            request_headers,
            ..
        } => (upstream, None, None, rewrite_host, request_headers),
        Plugin::Http2https {
            upstream,
            tls_server_name,
            tls_ca_file,
            rewrite_host,
            request_headers,
            ..
        } => {
            let origin = ReverseHttpTls {
                server_name: tls_server_name,
                ca_file: tls_ca_file,
            };
            (upstream, Some(origin), None, rewrite_host, request_headers)
        }
        Plugin::Https2http {
            upstream,
            tls_cert_file,
            tls_key_file,
            rewrite_host,
            request_headers,
            ..
        } => {
            let listener = ReverseListenerTls {
                certificate_file: tls_cert_file,
                key_file: tls_key_file,
            };
            (
                upstream,
                None,
                Some(listener),
                rewrite_host,
                request_headers,
            )
        }
        Plugin::Https2https {
            upstream,
            tls_cert_file,
            tls_key_file,
            tls_server_name,
            tls_ca_file,
            rewrite_host,
            request_headers,
            ..
        } => {
            let origin = ReverseHttpTls {
                server_name: tls_server_name,
                ca_file: tls_ca_file,
            };
            let listener = ReverseListenerTls {
                certificate_file: tls_cert_file,
                key_file: tls_key_file,
            };
            (
                upstream,
                Some(origin),
                Some(listener),
                rewrite_host,
                request_headers,
            )
        }
        _ => unreachable!("仅反向代理插件使用 HTTP 运行配置"),
    };
    let proxy = ReverseHttp::prepare(*upstream, origin_tls, host.as_deref(), headers)?;
    match listener_tls {
        Some(identity) => proxy.with_listener_tls(identity),
        None => Ok(proxy),
    }
}
