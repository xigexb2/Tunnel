//! 加载代理密码文件并校验有界的 Basic 凭据

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hyper::header::{HeaderMap, PROXY_AUTHORIZATION};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, path::Path};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MAX_USER_BYTES: usize = 64;
const MAX_PASSWORD_BYTES: usize = 256;
const MAX_FILE_BYTES: u64 = MAX_PASSWORD_BYTES as u64 + 2;
const MAX_ENCODED_BYTES: usize = (MAX_USER_BYTES + 1 + MAX_PASSWORD_BYTES).div_ceil(3) * 4;

pub(super) struct Credentials([u8; 32]);

impl Credentials {
    pub(super) fn prepare(user: &str, password_file: &Path) -> Result<Self> {
        ensure!(
            !user.is_empty()
                && user.len() <= MAX_USER_BYTES
                && !user
                    .chars()
                    .any(|character| character == ':' || character.is_control()),
            "HTTP CONNECT 用户名无效"
        );
        let password = read_password(password_file).context("读取 HTTP CONNECT 密码文件")?;
        let value = password.trim_end_matches(['\r', '\n']);
        ensure!(
            !value.is_empty()
                && value.len() <= MAX_PASSWORD_BYTES
                && !value.chars().any(char::is_control),
            "HTTP CONNECT 密码格式无效"
        );
        let mut digest = Sha256::new();
        digest.update(user.as_bytes());
        digest.update(b":");
        digest.update(value.as_bytes());
        Ok(Self(digest.finalize().into()))
    }

    pub(super) fn matches(&self, headers: &HeaderMap) -> bool {
        let mut values = headers.get_all(PROXY_AUTHORIZATION).iter();
        let Some(value) = values.next().and_then(|value| value.to_str().ok()) else {
            return false;
        };
        if values.next().is_some() {
            return false;
        }
        let Some((scheme, encoded)) = value.split_once(' ') else {
            return false;
        };
        let encoded = encoded.trim_start_matches(' ');
        if !scheme.eq_ignore_ascii_case("Basic") || encoded.len() > MAX_ENCODED_BYTES {
            return false;
        }
        STANDARD.decode(encoded).is_ok_and(|decoded| {
            let decoded = Zeroizing::new(decoded);
            let supplied: [u8; 32] = Sha256::digest(decoded.as_slice()).into();
            bool::from(self.0.ct_eq(&supplied))
        })
    }
}

fn read_password(path: &Path) -> Result<Zeroizing<String>> {
    ensure!(path.metadata()?.is_file(), "代理密码路径必须是普通文件");
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "代理密码路径必须是普通文件");
    ensure!(metadata.len() <= MAX_FILE_BYTES, "代理密码文件过大");
    let mut password = Zeroizing::new(String::new());
    file.take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut password)?;
    ensure!(password.len() as u64 <= MAX_FILE_BYTES, "代理密码文件过大");
    Ok(password)
}
