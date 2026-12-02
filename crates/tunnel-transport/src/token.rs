//! 原生传输口令在加密会话内通过认证请求头传递

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{fmt, path::Path};
use subtle::ConstantTimeEq;
use tokio::{fs, io::AsyncReadExt};
use tokio_tungstenite::tungstenite::http::HeaderValue;

mod ring;
pub use ring::{TransportTokenGate, TransportTokenSnapshot, TransportTokenStatus};

const ENCODED_LEN: usize = 43;
const SCHEME: &[u8] = b"Bearer ";

/// 持有经过格式校验的传输口令，调试输出始终脱敏
#[derive(Clone)]
pub struct TransportToken(HeaderValue);

impl TransportToken {
    /// 加载 32 字节随机口令的无填充 Base64URL 编码，允许末尾存在一个换行符
    pub async fn load(path: &Path) -> Result<Self> {
        ensure!(
            fs::metadata(path).await?.is_file(),
            "传输口令路径必须为普通文件"
        );
        let file = fs::File::open(path).await.context("打开传输口令文件")?;
        ensure!(
            file.metadata().await?.is_file(),
            "传输口令路径必须为普通文件"
        );
        let mut encoded = Vec::with_capacity(ENCODED_LEN + 3);
        file.take((ENCODED_LEN + 3) as u64)
            .read_to_end(&mut encoded)
            .await
            .context("读取传输口令文件")?;
        Self::from_file_bytes(&encoded)
    }

    fn from_file_bytes(encoded: &[u8]) -> Result<Self> {
        let value = encoded
            .strip_suffix(b"\r\n")
            .or_else(|| encoded.strip_suffix(b"\n"))
            .unwrap_or(encoded);
        Self::from_encoded(value)
    }

    pub fn from_encoded(value: &[u8]) -> Result<Self> {
        let mut decoded = [0; 33];
        ensure!(
            value.len() == ENCODED_LEN
                && URL_SAFE_NO_PAD.decode_slice(value, &mut decoded).ok() == Some(32),
            "传输口令必须为 32 字节随机值的无填充 Base64URL 编码"
        );
        let mut authorization = [0; SCHEME.len() + ENCODED_LEN];
        authorization[..SCHEME.len()].copy_from_slice(SCHEME);
        authorization[SCHEME.len()..].copy_from_slice(value);
        let mut header = HeaderValue::from_bytes(&authorization).context("构造传输认证请求头")?;
        header.set_sensitive(true);
        Ok(Self(header))
    }

    /// 调用方确保请求只有一个 Authorization 头；这里以常数时间比较其口令
    pub fn matches_bearer(&self, value: &HeaderValue) -> bool {
        let supplied = value.as_bytes();
        let expected = self.0.as_bytes();
        supplied.len() == expected.len()
            && supplied[..SCHEME.len()].eq_ignore_ascii_case(SCHEME)
            && bool::from(supplied[SCHEME.len()..].ct_eq(&expected[SCHEME.len()..]))
    }

    pub(super) fn header(&self) -> HeaderValue {
        self.0.clone()
    }

    pub(super) fn encoded(&self) -> &str {
        std::str::from_utf8(&self.0.as_bytes()[SCHEME.len()..])
            .expect("通信口令已经过 Base64URL 校验")
    }
}

impl fmt::Debug for TransportToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TransportToken([REDACTED])")
    }
}

impl PartialEq for TransportToken {
    fn eq(&self, other: &Self) -> bool {
        self.matches_bearer(&other.0)
    }
}

impl Eq for TransportToken {}
