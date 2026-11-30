//! 解析插件路径并收集禁止发布的凭据文件

use super::Plugin;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

impl Plugin {
    pub(super) fn resolve_paths(&mut self, base: &Path) {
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
            }
            | Self::Socks5 {
                password_file: http_password_file,
                ..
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
}

pub(super) fn protected_files(plugins: &[Plugin], protected: &[PathBuf]) -> Result<Vec<PathBuf>> {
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
            Plugin::Socks5 { password_file, .. } => {
                protected.push(
                    password_file
                        .canonicalize()
                        .context("解析 SOCKS5 密码文件")?,
                );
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
    Ok(protected)
}
