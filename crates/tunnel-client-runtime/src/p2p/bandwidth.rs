//! 在直连提供端共享映射限速并为每条 TCP 连接建立独立额度

use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex, PoisonError, Weak},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tunnel_protocol::p2p::BandwidthPolicy;
use tunnel_transport::bandwidth::{BandwidthLimiter, ConnectionBucket};

const CHUNK_SIZE: usize = 16 * 1024;

static ROUTES: std::sync::LazyLock<Mutex<HashMap<String, Weak<BandwidthLimiter>>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

pub(super) async fn bridge(
    tcp: &mut (impl AsyncRead + AsyncWrite + Unpin),
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    policy: Option<BandwidthPolicy>,
) -> io::Result<()> {
    let Some(policy) = policy else {
        copy_bidirectional(tcp, stream).await?;
        return Ok(());
    };
    let limiter = route(policy);
    let connection = limiter.connection_with_defaults(None);
    let (tcp_read, tcp_write) = tokio::io::split(tcp);
    let (quic_read, quic_write) = tokio::io::split(stream);
    tokio::try_join!(
        copy(quic_read, tcp_write, connection.ingress),
        copy(tcp_read, quic_write, connection.egress),
    )?;
    Ok(())
}

fn route(policy: BandwidthPolicy) -> Arc<BandwidthLimiter> {
    let mut routes = ROUTES.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(limiter) = routes.get(&policy.mapping).and_then(Weak::upgrade) {
        limiter.replace(policy.limits);
        return limiter;
    }
    routes.retain(|_, limiter| limiter.strong_count() != 0);
    let limiter = Arc::new(BandwidthLimiter::new(policy.limits));
    routes.insert(policy.mapping, Arc::downgrade(&limiter));
    limiter
}

async fn copy<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut reader: R,
    mut writer: W,
    mut bucket: ConnectionBucket<'_>,
) -> io::Result<()> {
    let mut buffer = [0; CHUNK_SIZE];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            return writer.shutdown().await;
        }
        bucket
            .acquire(count as u64)
            .await
            .map_err(io::Error::other)?;
        writer.write_all(&buffer[..count]).await?;
    }
}
