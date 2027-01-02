//! 仅在收到业务连接或明确的预热指令后发起签名直连协商。

use super::{Direct, STREAM_READY, STREAM_REQUEST, commit, endpoint, handshake, probe};
use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use tunnel_device_identity::ActiveIdentity;
use tunnel_protocol::{Request, p2p::lease::Audience};
use tunnel_transport as wire;
use uuid::Uuid;

/// Endpoint 逐次按公网业务请求协商，不占用普通访问者的预热通道。
pub(crate) async fn endpoint_visit(
    gateway_endpoint: &str,
    identity: (&ActiveIdentity, &str),
    path: &str,
    grant: Uuid,
    peer: SocketAddr,
    budget: Duration,
    datagram: bool,
) -> Result<Direct> {
    negotiate_visit(
        gateway_endpoint,
        identity,
        path,
        grant,
        (None, budget),
        Mode::Endpoint(peer, datagram),
    )
    .await
}

enum Mode<'a> {
    Client,
    Endpoint(SocketAddr, bool),
    Prewarm(Option<&'a str>),
}

pub(crate) async fn visit(
    gateway_endpoint: &str,
    (identity, root): (&ActiveIdentity, &str),
    path: &str,
    grant: Uuid,
    attempt: Option<&str>,
    budget: Duration,
) -> Result<Direct> {
    negotiate_visit(
        gateway_endpoint,
        (identity, root),
        path,
        grant,
        (attempt, budget),
        Mode::Client,
    )
    .await
}

pub(crate) async fn prewarm(
    gateway_endpoint: &str,
    (identity, root): (&ActiveIdentity, &str),
    path: &str,
    grant: Uuid,
    budget: Duration,
    primary_source: Option<&str>,
) -> Result<Direct> {
    negotiate_visit(
        gateway_endpoint,
        (identity, root),
        path,
        grant,
        (None, budget),
        Mode::Prewarm(primary_source),
    )
    .await
}

async fn negotiate_visit(
    gateway_endpoint: &str,
    (identity, root): (&ActiveIdentity, &str),
    path: &str,
    grant: Uuid,
    (attempt, budget): (Option<&str>, Duration),
    mode: Mode<'_>,
) -> Result<Direct> {
    let datagram = matches!(mode, Mode::Endpoint(_, true));
    let (prewarm, primary_source, peer) = match mode {
        Mode::Client => (false, None, None),
        Mode::Prewarm(source) => (true, source, None),
        Mode::Endpoint(peer, _) => (false, None, Some(peer)),
    };
    timeout(budget, async {
        let (mut control, report) = if prewarm {
            wire::connect_p2p_prewarm(gateway_endpoint, path, &identity.tls).await?
        } else {
            wire::connect_p2p_visit(gateway_endpoint, path, &identity.tls, attempt).await?
        };
        let request = match mode {
            Mode::Endpoint(peer, true) => Request::P2pVisitEndpointUdp { grant, peer },
            _ => Request::P2pVisitManaged {
                grant,
                trust: Vec::new(),
                peer,
            },
        };
        wire::send(&mut control, &request).await?;
        let exchange =
            probe::exchange(&mut control, root, identity, Some(path), Audience::Visitor).await?;
        ensure!(
            !prewarm || exchange.reuse,
            "对端未确认无业务拨号的 XTCP 预热"
        );
        // 首条流直接承载业务，必须在提交前确认提供端不会把该流当作复用信令流丢弃。
        ensure!(
            peer.is_none() || !exchange.reuse,
            "Endpoint 直连不支持预热复用"
        );
        let mut endpoint = endpoint(exchange.udp, None)?;
        endpoint.set_default_client_config(exchange.identity.client(exchange.trust)?);
        let connection = handshake::connect(
            &endpoint,
            &exchange.peer,
            exchange.pin.as_deref(),
            primary_source,
        )
        .await?;
        let source = exchange.peer.observed_by(connection.remote_address());
        tracing::debug!(
            candidate = %source,
            managed = exchange.pin.is_some(),
            "XTCP 已选中候选地址"
        );
        let (mut tx, mut rx) = connection.open_bi().await?;
        tx.write_all(&[STREAM_REQUEST]).await?;
        ensure!(
            rx.read_u8().await? == STREAM_READY,
            "直连提供端未确认目标就绪"
        );
        let mut direct = commit(
            endpoint,
            control,
            tx,
            rx,
            (exchange.id, false, report, exchange.lease),
        )
        .await?;
        direct.connection = exchange.reuse.then_some((connection, source));
        if peer.is_some() {
            // 入口流仍由调用方持有。路径选择、报告确认和激活都成功后才能交出首包。
            if direct.select_path {
                wire::send(&mut direct.control, &Request::P2pDirectSelected).await?;
                direct.select_path = false;
            }
            if direct.replay {
                super::report_queue::grant(&mut direct.control).await?;
                direct.replay = false;
            }
            direct.lease.guard().check()?;
            direct.stream.write_u8(super::STREAM_ACTIVATE).await?;
            direct.activated = true;
            direct.datagram = datagram;
        }
        Ok(direct)
    })
    .await
    .context("XTCP 访问协商超时")?
}
