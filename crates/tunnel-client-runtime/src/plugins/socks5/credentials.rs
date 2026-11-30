//! 加载 RFC 1929 用户名与密码并校验固定长度摘要

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, path::Path};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(super) const MAX_FIELD_BYTES: usize = u8::MAX as usize;
const MAX_FILE_BYTES: u64 = MAX_FIELD_BYTES as u64 + 2;

pub(super) struct Credentials([u8; 32]);

impl Credentials {
    pub(super) fn prepare(username: &str, password_file: &Path) -> Result<Self> {
        ensure!(valid_field(username), "SOCKS5 用户名无效");
        let contents = read_password(password_file).context("读取 SOCKS5 密码文件")?;
        let password = contents
            .strip_suffix("\r\n")
            .or_else(|| contents.strip_suffix('\n'))
            .unwrap_or(contents.as_str());
        ensure!(valid_field(password), "SOCKS5 密码格式无效");
        Ok(Self(digest(username.as_bytes(), password.as_bytes())))
    }

    pub(super) fn matches(&self, username: &[u8], password: &[u8]) -> bool {
        let supplied = Zeroizing::new(digest(username, password));
        bool::from(self.0.ct_eq(supplied.as_slice()))
    }
}

fn valid_field(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_FIELD_BYTES && !value.chars().any(char::is_control)
}

fn digest(username: &[u8], password: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    // 长度前缀划分用户名与密码，避免不同凭据组合形成同一输入
    hash.update([username.len() as u8]);
    hash.update(username);
    hash.update(password);
    hash.finalize().into()
}

fn read_password(path: &Path) -> Result<Zeroizing<String>> {
    ensure!(path.metadata()?.is_file(), "SOCKS5 密码路径必须是普通文件");
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "SOCKS5 密码路径必须是普通文件");
    ensure!(metadata.len() <= MAX_FILE_BYTES, "SOCKS5 密码文件过大");
    let mut password = Zeroizing::new(String::new());
    file.take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut password)?;
    ensure!(
        password.len() as u64 <= MAX_FILE_BYTES,
        "SOCKS5 密码文件过大"
    );
    Ok(password)
}
