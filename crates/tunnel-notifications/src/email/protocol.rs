//! 限长读取 SMTP 多行回复，区分提交前失败与提交后的未知结果

use crate::SendResult;
use std::time::Duration;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    time::timeout,
};

const REPLY_LINE: usize = 512;
const REPLY_LINES: usize = 32;
const STEP: Duration = Duration::from_secs(2);

pub(super) struct Connection<S>(BufReader<S>);

pub(super) struct Reply {
    code: u16,
    lines: Vec<Vec<u8>>,
}

impl Reply {
    pub(super) fn code(&self) -> u16 {
        self.code
    }

    pub(super) fn expect(&self, code: u16, permanent: &'static str) -> Result<(), SendResult> {
        match self.code {
            got if got == code => Ok(()),
            400..=499 => Err(SendResult::Retry("smtp_temporary_rejection", None)),
            _ => Err(SendResult::Failed(permanent)),
        }
    }

    pub(super) fn supports_starttls(&self) -> bool {
        self.lines
            .iter()
            .any(|line| line.eq_ignore_ascii_case(b"STARTTLS"))
    }

    pub(super) fn supports_auth_plain(&self) -> bool {
        self.lines.iter().any(|line| {
            let mut words = line.split(|byte| *byte == b' ' || *byte == b'=');
            words
                .next()
                .is_some_and(|v| v.eq_ignore_ascii_case(b"AUTH"))
                && words.any(|v| v.eq_ignore_ascii_case(b"PLAIN"))
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    pub(super) fn new(inner: S) -> Self {
        Self(BufReader::with_capacity(2048, inner))
    }

    pub(super) fn into_inner(self) -> Result<S, SendResult> {
        // 明文服务端不得在 STARTTLS 确认后附带其他预读数据
        if !self.0.buffer().is_empty() {
            return Err(SendResult::Failed("smtp_starttls_unexpected_data"));
        }
        Ok(self.0.into_inner())
    }

    pub(super) async fn reply(&mut self) -> Result<Reply, SendResult> {
        timeout(STEP, self.read_reply())
            .await
            .map_err(|_| SendResult::Retry("smtp_reply_timeout", None))?
    }

    async fn read_reply(&mut self) -> Result<Reply, SendResult> {
        let mut lines = Vec::new();
        let mut line = Vec::with_capacity(REPLY_LINE);
        let mut expected = None;
        for _ in 0..REPLY_LINES {
            line.clear();
            let size = (&mut self.0)
                .take(REPLY_LINE as u64)
                .read_until(b'\n', &mut line)
                .await
                .map_err(|_| SendResult::Retry("smtp_reply_missing", None))?;
            if size == 0 {
                return Err(SendResult::Retry("smtp_reply_missing", None));
            }
            if size < 5 || !line.ends_with(b"\r\n") || !line[..3].iter().all(u8::is_ascii_digit) {
                return Err(SendResult::Failed("smtp_reply_invalid"));
            }
            let code = u16::from(line[0] - b'0') * 100
                + u16::from(line[1] - b'0') * 10
                + u16::from(line[2] - b'0');
            if !(200..=599).contains(&code) || expected.is_some_and(|prior| prior != code) {
                return Err(SendResult::Failed("smtp_reply_invalid"));
            }
            match line[3] {
                b'\r' if size == 5 => return Ok(Reply { code, lines }),
                b' ' if size >= 6 => {
                    lines.push(line[4..size - 2].to_vec());
                    return Ok(Reply { code, lines });
                }
                b'-' if size >= 6 => lines.push(line[4..size - 2].to_vec()),
                _ => return Err(SendResult::Failed("smtp_reply_invalid")),
            }
            expected = Some(code);
        }
        Err(SendResult::Failed("smtp_reply_too_large"))
    }

    pub(super) async fn command(&mut self, data: &[u8]) -> Result<Reply, SendResult> {
        timeout(STEP, self.write(data))
            .await
            .map_err(|_| SendResult::Retry("smtp_write_timeout", None))?
            .map_err(|_| SendResult::Retry("smtp_write_failed", None))?;
        self.reply().await
    }

    pub(super) async fn submit(&mut self, data: &[u8]) -> Result<Reply, SendResult> {
        timeout(STEP, self.write(data))
            .await
            .map_err(|_| SendResult::Uncertain("smtp_submission_unknown"))?
            .map_err(|_| SendResult::Uncertain("smtp_submission_unknown"))?;
        self.reply()
            .await
            .map_err(|_| SendResult::Uncertain("smtp_submission_unknown"))
    }

    async fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.0.get_mut().write_all(data).await?;
        self.0.get_mut().flush().await
    }
}
