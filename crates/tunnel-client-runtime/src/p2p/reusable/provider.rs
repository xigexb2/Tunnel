//! 提供端在收到实际业务流后拨号，并独立记录累计流量。

use super::{
    super::{
        Direct, STREAM_ACTIVATE, STREAM_READY, bandwidth, lease, report_queue, reporting, traffic,
    },
    MAX_STREAMS, NORMAL_CLOSE, OPEN_BUDGET, STREAM_APPLICATION,
};
use anyhow::{Context, Result, ensure};
use quinn::Connection;
use std::{net::SocketAddr, sync::Arc};
use tokio::{io::AsyncReadExt, net::TcpStream, task::JoinSet, time::timeout};
use tunnel_transport::{self as wire, QuicStream};

pub(in crate::p2p) async fn provide(
    mut direct: Direct,
    target: SocketAddr,
    report: Option<reporting::Context<'_>>,
) -> Result<()> {
    let (connection, _) = direct.connection.take().context("缺少 XTCP 复用连接")?;
    direct.lease.guard().check()?;
    ensure!(
        timeout(OPEN_BUDGET, direct.stream.read_u8()).await?? == STREAM_ACTIVATE,
        "XTCP 复用会话未激活"
    );
    let Direct {
        access_id,
        endpoint,
        mut control,
        mut lease,
        stream,
        bandwidth,
        ..
    } = direct;
    drop(stream);
    tracing::info!(%access_id, "XTCP 已使用 QUIC 直连");
    let guard = lease.guard();
    let counters = Arc::new(traffic::Counts::default());
    let link = Arc::new(bandwidth::LinkRate::default());
    let mut tasks = JoinSet::new();
    let normal = tokio::select! {
        biased;
        _ = traffic::signal(&mut control, &mut lease, None, Some(&link)) => false,
        () = reporting::checkpoint(report.as_ref(), &counters) => unreachable!(),
        result = accept_applications(&connection, target, counters.clone(), (bandwidth, link.clone()), &guard, &mut tasks) => {
            matches!(result, quinn::ConnectionError::ApplicationClosed(close) if close.error_code == NORMAL_CLOSE.into())
        },
    };
    tasks.shutdown().await;
    let counts = counters.snapshot();
    let queued = reporting::persist(report.as_ref(), counts, normal).await;
    if normal && traffic::finish(&mut control, counts).await.is_ok() {
        report_queue::acknowledge(queued).await;
    }
    endpoint.close(0_u8.into(), b"closed");
    Ok(())
}

async fn accept_applications(
    connection: &Connection,
    target: SocketAddr,
    counters: Arc<traffic::Counts>,
    (policy, link): (
        Option<tunnel_protocol::p2p::BandwidthPolicy>,
        Arc<bandwidth::LinkRate>,
    ),
    guard: &lease::Guard,
    tasks: &mut JoinSet<Result<()>>,
) -> quinn::ConnectionError {
    loop {
        tokio::select! {
            biased;
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            streams = connection.accept_bi(), if tasks.len() < usize::from(MAX_STREAMS) => {
                let (mut tx, mut rx) = match streams {
                    Ok(streams) => streams,
                    Err(error) => return error,
                };
                let counters = counters.clone();
                let policy = policy.clone();
                let link = link.clone();
                let guard = (*guard).clone();
                tasks.spawn(async move {
                    let mut tcp = timeout(OPEN_BUDGET, async {
                        guard.check()?;
                        ensure!(rx.read_u8().await? == STREAM_APPLICATION, "复用业务流格式无效");
                        guard.check()?;
                        let tcp = TcpStream::connect(target).await?;
                        guard.check()?;
                        tx.write_all(&[STREAM_READY]).await?;
                        Ok::<_, anyhow::Error>(tcp)
                    }).await??;
                    wire::tune_tcp(&tcp);
                    let acknowledged = tx.stopped();
                    let mut stream = QuicStream::new(tx, rx);
                    bandwidth::bridge(
                        &mut traffic::Meter::new(&mut guard.wrap(&mut tcp), &counters.up),
                        &mut traffic::Meter::new(&mut guard.wrap(&mut stream), &counters.down),
                        policy,
                        Some(&link),
                    ).await?;
                    let _ = timeout(OPEN_BUDGET, acknowledged).await??;
                    Ok(())
                });
            }
        }
    }
}
