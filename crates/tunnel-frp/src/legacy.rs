//! FRP v1 控制通道与工作连接使用的 AES-128-CFB128 流

use std::io;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use aws_lc_rs::cipher::{
    AES_128, AES_CFB_IV_LEN, DecryptionContext, EncryptionContext, StreamingDecryptingKey,
    StreamingEncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::{pbkdf2, rand};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zeroize::Zeroizing;

use crate::Error;
use crate::stream::{WriteBuffer, crypto_error, poll_fill};

/// 单次向 CFB 引擎提交的数据量上限
const CHUNK: usize = 8 * 1024;

/// 每个方向单独发送 IV 并维护连续的 CFB 状态
pub struct LegacyCfbStream<S> {
    stream: S,
    reader: LegacyReader,
    writer: StreamingEncryptingKey,
    write_iv: Option<[u8; AES_CFB_IV_LEN]>,
    output: WriteBuffer,
    read_failed: bool,
}

enum LegacyReader {
    Init {
        key: Option<UnboundCipherKey>,
        iv: Vec<u8>,
    },
    Active(StreamingDecryptingKey),
}

/// 使用 FRP v0.72.0 的工作流/旧版控制流加密格式包裹双向 I/O
///
/// 每个方向的第一个密文前发送各自的随机 IV
pub fn legacy_cfb<S>(stream: S, key: &[u8]) -> Result<LegacyCfbStream<S>, Error> {
    let mut derived = Zeroizing::new([0; AES_CFB_IV_LEN]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA1,
        NonZeroU32::new(64).expect("PBKDF2 迭代次数非零"),
        b"frp",
        key,
        derived.as_mut(),
    );
    let read_key = UnboundCipherKey::new(&AES_128, derived.as_ref()).map_err(|_| Error::Crypto)?;
    let write_key = UnboundCipherKey::new(&AES_128, derived.as_ref()).map_err(|_| Error::Crypto)?;
    let mut iv = [0; AES_CFB_IV_LEN];
    rand::fill(&mut iv).map_err(|_| Error::Crypto)?;
    let context = EncryptionContext::Iv128(iv.into());
    let writer =
        StreamingEncryptingKey::less_safe_cfb128(write_key, context).map_err(|_| Error::Crypto)?;
    Ok(LegacyCfbStream {
        stream,
        reader: LegacyReader::Init {
            key: Some(read_key),
            iv: Vec::new(),
        },
        writer,
        write_iv: Some(iv),
        output: WriteBuffer::default(),
        read_failed: false,
    })
}

impl<S: AsyncRead + Unpin> LegacyCfbStream<S> {
    /// 读取 IV 或解密任意长度的后续密文
    fn poll_decrypt(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let LegacyReader::Init { key, iv } = &mut self.reader {
            if !ready!(poll_fill(&mut self.stream, cx, iv, AES_CFB_IV_LEN))? {
                return Poll::Ready(Ok(()));
            }
            let context =
                DecryptionContext::Iv128(iv.as_slice().try_into().map_err(|_| crypto_error())?);
            let key = key.take().ok_or_else(crypto_error)?;
            self.reader = LegacyReader::Active(
                StreamingDecryptingKey::cfb128(key, context).map_err(|_| crypto_error())?,
            );
        }
        let LegacyReader::Active(reader) = &mut self.reader else {
            return Poll::Ready(Err(crypto_error()));
        };
        let mut input = [0; CHUNK];
        let amount = out.remaining().min(input.len());
        let mut buffer = ReadBuf::new(&mut input[..amount]);
        ready!(Pin::new(&mut self.stream).poll_read(cx, &mut buffer))?;
        let data = buffer.filled();
        if !data.is_empty() {
            let mut decoded = [0; CHUNK + AES_CFB_IV_LEN - 1];
            let clear = reader
                .update(data, &mut decoded)
                .map_err(|_| crypto_error())?;
            if clear.written().len() != data.len() {
                return Poll::Ready(Err(crypto_error()));
            }
            out.put_slice(clear.written());
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for LegacyCfbStream<S> {
    /// 连续解密并保留已经读到的部分 IV
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.read_failed {
            return Poll::Ready(Err(crypto_error()));
        }
        let result = self.poll_decrypt(cx, out);
        if let Poll::Ready(Err(_)) = result {
            self.read_failed = true;
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for LegacyCfbStream<S> {
    /// 加密一批字节，部分写入时缓冲剩余密文
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Self {
            stream,
            writer,
            write_iv,
            output,
            ..
        } = self.get_mut();
        let amount = input.len().min(CHUNK);
        output.poll_accept(stream, cx, amount, |buffer| {
            if let Some(iv) = write_iv.take() {
                buffer.extend_from_slice(&iv);
            }
            let start = buffer.len();
            buffer.resize(start + amount + AES_CFB_IV_LEN - 1, 0);
            let encoded = writer
                .update(&input[..amount], &mut buffer[start..])
                .map_err(|_| crypto_error())?;
            if encoded.written().len() != amount {
                return Err(crypto_error());
            }
            buffer.truncate(start + amount);
            Ok(())
        })
    }

    /// 刷新已接受的密文
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.output.poll_drain(&mut this.stream, cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    /// 发完已接受的密文后关闭发送方向
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.output.poll_drain(&mut this.stream, cx))?;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}
