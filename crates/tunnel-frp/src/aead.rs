//! FRP v2 控制通道的双向密钥派生和 AEAD 记录

use std::io::{self, ErrorKind};
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use aws_lc_rs::{aead, hkdf, rand};
use chacha20poly1305::{KeyInit, Tag, XChaCha20Poly1305, XNonce, aead::AeadInOut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zeroize::Zeroizing;

use crate::hello::{Algorithm, Negotiation};
use crate::stream::{WriteBuffer, crypto_error, poll_fill};
use crate::{ControlRole, Error};

/// 单条 golib AEAD 记录最大明文字节数
const MAX_PLAINTEXT: usize = 64 * 1024;
/// 两种 AEAD 算法都使用 16 字节的认证标签
const TAG_LEN: usize = 16;
/// golib AEAD 记录的长度头字节数
const HEADER_LEN: usize = 4;

/// AEAD 流的初始 nonce 与当前记录 nonce
struct Nonce {
    initial: Vec<u8>,
    current: Vec<u8>,
    count: u64,
}

impl Nonce {
    /// 从流首部的明文 nonce 初始化独立的收发状态
    fn new(initial: Vec<u8>) -> Self {
        Self {
            current: initial.clone(),
            initial,
            count: 0,
        }
    }

    /// 将流首部 nonce 和记录长度绑定至认证数据
    fn aad(&self, header: &[u8]) -> ([u8; 24 + HEADER_LEN], usize) {
        let offset = self.initial.len();
        let mut data = [0; 24 + HEADER_LEN];
        data[..offset].copy_from_slice(&self.initial);
        data[offset..offset + HEADER_LEN].copy_from_slice(header);
        (data, offset + HEADER_LEN)
    }

    /// 检查当前方向是否还能收发记录
    fn check_limit(&self, cipher: &Cipher) -> io::Result<()> {
        if matches!(cipher, Cipher::Aes(_)) && self.count >= 1u64 << 32 {
            return Err(crypto_error());
        }
        Ok(())
    }

    /// 按大端整数顺序递增记录 nonce，拒绝回绕
    fn advance(&mut self) -> io::Result<()> {
        for byte in self.current.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                self.count = self.count.checked_add(1).ok_or_else(crypto_error)?;
                return Ok(());
            }
        }
        Err(crypto_error())
    }
}

enum Cipher {
    Aes(aead::LessSafeKey),
    XChaCha(XChaCha20Poly1305),
}

impl Cipher {
    /// 返回每个方向需要从流首部读取的 nonce 字节数
    fn nonce_len(&self) -> usize {
        match self {
            Self::Aes(_) => 12,
            Self::XChaCha(_) => 24,
        }
    }

    /// HKDF 标签绑定算法名称和通信方向
    fn derive(secret: &hkdf::Prk, algorithm: Algorithm, direction: &str) -> Result<Self, Error> {
        struct KeyLength;
        impl hkdf::KeyType for KeyLength {
            /// 两种 v2 AEAD 算法均使用 32 字节密钥
            fn len(&self) -> usize {
                32
            }
        }
        let info = format!("frp wire v2 control aead {} {direction}", algorithm.name());
        let info = [info.as_bytes()];
        let mut key = Zeroizing::new([0; 32]);
        secret
            .expand(&info, KeyLength)
            .and_then(|value| value.fill(key.as_mut()))
            .map_err(|_| Error::Crypto)?;
        match algorithm {
            Algorithm::Aes256Gcm => aead::UnboundKey::new(&aead::AES_256_GCM, key.as_ref())
                .map(aead::LessSafeKey::new)
                .map(Self::Aes)
                .map_err(|_| Error::Crypto),
            Algorithm::XChaCha20Poly1305 => XChaCha20Poly1305::new_from_slice(key.as_ref())
                .map(Self::XChaCha)
                .map_err(|_| Error::Crypto),
        }
    }

    /// 就地加密并在密文末尾追加认证标签
    fn seal(&self, nonce: &Nonce, packet: &mut Vec<u8>, start: usize) -> io::Result<()> {
        nonce.check_limit(self)?;
        let (aad, size) = nonce.aad(&packet[start..start + HEADER_LEN]);
        let aad = &aad[..size];
        let data = &mut packet[start + HEADER_LEN..];
        match self {
            Self::Aes(key) => {
                let current = aead::Nonce::try_assume_unique_for_key(&nonce.current)
                    .map_err(|_| crypto_error())?;
                let tag = key
                    .seal_in_place_separate_tag(current, aead::Aad::from(aad), data)
                    .map_err(|_| crypto_error())?;
                packet.extend_from_slice(tag.as_ref());
            }
            Self::XChaCha(key) => {
                let current =
                    <&XNonce>::try_from(nonce.current.as_slice()).map_err(|_| crypto_error())?;
                let tag = key
                    .encrypt_inout_detached(current, aad, data.into())
                    .map_err(|_| crypto_error())?;
                packet.extend_from_slice(&tag);
            }
        }
        Ok(())
    }

    /// 认证长度和密文，再就地解密并返回明文末尾位置
    fn open(&self, nonce: &Nonce, packet: &mut [u8]) -> io::Result<usize> {
        nonce.check_limit(self)?;
        let (header, payload) = packet.split_at_mut(HEADER_LEN);
        let (aad, size) = nonce.aad(header);
        let aad = &aad[..size];
        match self {
            Self::Aes(key) => {
                let current = aead::Nonce::try_assume_unique_for_key(&nonce.current)
                    .map_err(|_| crypto_error())?;
                key.open_in_place(current, aead::Aad::from(aad), payload)
                    .map_err(|_| crypto_error())?;
            }
            Self::XChaCha(key) => {
                let (data, tag) = payload.split_at_mut(payload.len() - TAG_LEN);
                let current =
                    <&XNonce>::try_from(nonce.current.as_slice()).map_err(|_| crypto_error())?;
                let tag = <&Tag>::try_from(&*tag).map_err(|_| crypto_error())?;
                key.decrypt_inout_detached(current, aad, data.into(), tag)
                    .map_err(|_| crypto_error())?;
            }
        }
        Ok(packet.len() - TAG_LEN)
    }
}

/// 连接方向各持有密钥、起始 nonce 和记录序号
pub(crate) struct AeadStream<S> {
    stream: S,
    read_key: Cipher,
    read_nonce: Option<Nonce>,
    input: Vec<u8>,
    plaintext: Range<usize>,
    read_failed: bool,
    write_key: Cipher,
    write_nonce: Nonce,
    send_write_nonce: bool,
    output: WriteBuffer,
}

impl<S> AeadStream<S> {
    /// 派生方向专用密钥并从系统随机源获取发送方向 nonce
    pub(crate) fn new(
        stream: S,
        negotiation: Negotiation,
        key: &[u8],
        role: ControlRole,
    ) -> Result<Self, Error> {
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, negotiation.transcript.as_ref());
        let key = salt.extract(key);
        let (read, write) = match role {
            ControlRole::Client => ("server-to-client", "client-to-server"),
            ControlRole::Server => ("client-to-server", "server-to-client"),
        };
        let read_key = Cipher::derive(&key, negotiation.algorithm, read)?;
        let write_key = Cipher::derive(&key, negotiation.algorithm, write)?;
        let mut initial = vec![0; write_key.nonce_len()];
        rand::fill(&mut initial).map_err(|_| Error::Crypto)?;
        Ok(Self {
            stream,
            read_key,
            read_nonce: None,
            input: Vec::new(),
            plaintext: 0..0,
            read_failed: false,
            write_key,
            write_nonce: Nonce::new(initial),
            send_write_nonce: true,
            output: WriteBuffer::default(),
        })
    }
}

impl<S: AsyncRead + Unpin> AeadStream<S> {
    /// 读取并认证一条 AEAD 记录，保留取消前读入的字节
    fn poll_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if self.read_nonce.is_none() {
            if !ready!(poll_fill(
                &mut self.stream,
                cx,
                &mut self.input,
                self.read_key.nonce_len(),
            ))? {
                return Poll::Ready(Ok(false));
            }
            self.read_nonce = Some(Nonce::new(std::mem::take(&mut self.input)));
        }
        if !ready!(poll_fill(&mut self.stream, cx, &mut self.input, HEADER_LEN))? {
            return Poll::Ready(Ok(false));
        }
        let length =
            u32::from_be_bytes(self.input[..HEADER_LEN].try_into().expect("AEAD 长度字段"));
        let length = length as usize;
        if !(TAG_LEN..=MAX_PLAINTEXT + TAG_LEN).contains(&length) {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::InvalidData,
                "FRP AEAD ciphertext length is invalid",
            )));
        }
        ready!(poll_fill(
            &mut self.stream,
            cx,
            &mut self.input,
            HEADER_LEN + length,
        ))?;
        let nonce = self.read_nonce.as_mut().ok_or_else(crypto_error)?;
        let end = self.read_key.open(nonce, &mut self.input)?;
        nonce.advance()?;
        self.plaintext = HEADER_LEN..end;
        Poll::Ready(Ok(true))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for AeadStream<S> {
    /// 从已认证的记录提供连续明文流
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
        while self.plaintext.is_empty() {
            match ready!(self.poll_record(cx)) {
                Ok(false) => return Poll::Ready(Ok(())),
                Ok(true) => {
                    if self.plaintext.is_empty() {
                        self.input.clear();
                        // 为连续的零字节记录保留运行时调度机会
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                Err(error) => {
                    self.read_failed = true;
                    return Poll::Ready(Err(error));
                }
            }
        }
        let start = self.plaintext.start;
        let count = out.remaining().min(self.plaintext.len());
        out.put_slice(&self.input[start..start + count]);
        self.plaintext.start += count;
        if self.plaintext.is_empty() {
            self.input.clear();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AeadStream<S> {
    /// 将一批明文封装为一条 AEAD 记录
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Self {
            stream,
            write_key,
            write_nonce,
            send_write_nonce,
            output,
            ..
        } = self.get_mut();
        let amount = input.len().min(MAX_PLAINTEXT);
        output.poll_accept(stream, cx, amount, |packet| {
            if std::mem::take(send_write_nonce) {
                packet.extend_from_slice(&write_nonce.initial);
            }
            let start = packet.len();
            packet.extend_from_slice(&((amount + TAG_LEN) as u32).to_be_bytes());
            packet.extend_from_slice(&input[..amount]);
            write_key.seal(write_nonce, packet, start)?;
            write_nonce.advance()?;
            Ok(())
        })
    }

    /// 刷新已接受的 AEAD 记录
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.output.poll_drain(&mut this.stream, cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    /// 发完已接受的记录后关闭发送方向
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.output.poll_drain(&mut this.stream, cx))?;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}
