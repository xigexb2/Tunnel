//! 在 FRP 代理的业务字节上应用共享服务端限速。
//!
//! 创建时间：2026-12-11T21:30:03+08:00
//! 版本：0.0.1
//! 作者：xigexb

use super::{BoxStream, business::wrap_payload};
use anyhow::Result;
use std::{
    future::Future,
    io,
    num::NonZeroU64,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tunnel_frp::NewProxy;
use tunnel_transport::bandwidth::{BandwidthLimiter, BandwidthLimits, ByteRate};

/// 暂存一段已从业务流读出但仍在等待额度的数据。
const BUFFER_BYTES: usize = 8 * 1024;

/// 同一代理的工作流和收发方向共享额度。
#[derive(Clone)]
pub(super) struct RateLimit {
    bucket: Arc<BandwidthLimiter>,
    chunk: usize,
}

impl RateLimit {
    /// 按 FRP 的二进制单位解析正数速率，使用一秒流量作为突发容量。
    pub(super) fn from_proxy(proxy: &NewProxy) -> Option<Self> {
        if proxy.bandwidth_limit_mode != "server" {
            return None;
        }
        let value = proxy.bandwidth_limit.trim();
        let (number, unit) = value
            .strip_suffix("KB")
            .map(|number| (number, 1024.0))
            .or_else(|| value.strip_suffix("MB").map(|number| (number, 1048576.0)))?;
        let bytes = number.parse::<f64>().ok()? * unit;
        if !bytes.is_finite() || bytes <= 0.0 || bytes >= 2_f64.powi(63) {
            return None;
        }
        let bytes = NonZeroU64::new(bytes as u64)?;
        let rate = ByteRate {
            bytes_per_second: bytes,
            burst_bytes: bytes,
        };
        let bucket = Arc::new(BandwidthLimiter::new(BandwidthLimits {
            ingress: Some(rate),
            ..BandwidthLimits::default()
        }));
        Some(Self {
            bucket,
            chunk: bytes.get().min(BUFFER_BYTES as u64) as usize,
        })
    }

    /// 借用既有映射入向桶作为双向共用额度。取消等待释放排队位置。
    fn reserve(&self, bytes: usize) -> Wait {
        let bucket = self.bucket.clone();
        Box::pin(async move {
            bucket
                .connection_with_defaults(None)
                .ingress
                .acquire(bytes as u64)
                .await
                .map_err(io::Error::other)
        })
    }
}

/// 在加解密和压缩的外层限制业务字节。控制消息由调用方提前发送。
pub(super) fn wrap_work(
    stream: BoxStream,
    token: &[u8],
    proxy: &NewProxy,
    rate: Option<&RateLimit>,
) -> Result<BoxStream> {
    let stream = wrap_payload(stream, token, proxy.use_encryption, proxy.use_compression)?;
    let Some(rate) = rate else {
        return Ok(stream);
    };
    Ok(Box::new(Limited {
        stream,
        rate: rate.clone(),
        read: PendingRead::default(),
        write: PendingWrite::default(),
    }))
}

type Wait = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

struct Limited {
    stream: BoxStream,
    rate: RateLimit,
    read: PendingRead,
    write: PendingWrite,
}

#[derive(Default)]
struct PendingRead {
    buffer: Vec<u8>,
    offset: usize,
    count: usize,
    wait: Option<Wait>,
}

#[derive(Default)]
struct PendingWrite {
    bytes: usize,
    wait: Option<Wait>,
}

impl AsyncRead for Limited {
    /// 按实际读到的字节扣减，等待期间保留本次数据和读取进度。
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        target: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if target.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let Self {
            stream, rate, read, ..
        } = self.get_mut();
        if read.offset == read.count {
            let capacity = rate.chunk.min(target.remaining());
            if read.buffer.len() < capacity {
                read.buffer.resize(capacity, 0);
            }
            let mut buffer = ReadBuf::new(&mut read.buffer[..capacity]);
            ready!(Pin::new(stream).poll_read(cx, &mut buffer))?;
            let count = buffer.filled().len();
            if count == 0 {
                return Poll::Ready(Ok(()));
            }
            read.offset = 0;
            read.count = count;
            read.wait = Some(rate.reserve(count));
        }
        if let Some(wait) = &mut read.wait {
            ready!(wait.as_mut().poll(cx))?;
            read.wait = None;
        }
        let count = target.remaining().min(read.count - read.offset);
        target.put_slice(&read.buffer[read.offset..read.offset + count]);
        read.offset += count;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Limited {
    /// 先申请一段额度，再向底层写入。底层写入等待时保留已获额度。
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Self {
            stream,
            rate,
            write,
            ..
        } = self.get_mut();
        if write.bytes == 0 {
            write.bytes = rate.chunk.min(buffer.len());
            write.wait = Some(rate.reserve(write.bytes));
        }
        if let Some(wait) = &mut write.wait {
            ready!(wait.as_mut().poll(cx))?;
            write.wait = None;
        }
        let count = write.bytes.min(buffer.len());
        let written = ready!(Pin::new(stream).poll_write(cx, &buffer[..count]))?;
        write.bytes -= written;
        Poll::Ready(Ok(written))
    }

    /// 刷新已交给业务流的写入数据。
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    /// 关闭工作流写侧，并撤销未完成写入的额度等待。
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write = PendingWrite::default();
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
