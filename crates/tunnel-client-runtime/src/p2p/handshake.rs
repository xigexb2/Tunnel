//! 在已授权的少量候选地址之间选择通过双向认证的 QUIC 路径

use super::{STREAM_REQUEST, identity::SERVER_NAME, probe::PeerCandidates};
use anyhow::{Context, Result, bail, ensure};
use futures_util::{StreamExt, stream::FuturesUnordered};
use quinn::{Endpoint, Incoming, RecvStream, SendStream};
use rustls::pki_types::CertificateDer;
use std::{collections::HashSet, sync::Arc, time::Duration};
use tokio::{
    io::AsyncReadExt,
    task::JoinSet,
    time::{sleep, timeout},
};

const SAME_SOURCE_DELAY: Duration = Duration::from_millis(75);
const REBOUND_TIMEOUT: Duration = Duration::from_millis(750);
const MAX_ACTIVE_REBOUND: usize = 2;
const MAX_REBOUND_ATTEMPTS: usize = 8;

type AcceptedStream = (quinn::Connection, SendStream, RecvStream);

pub(super) async fn connect(
    endpoint: &Endpoint,
    candidates: &PeerCandidates,
    pin: Option<&str>,
    primary_source: Option<&str>,
) -> Result<quinn::Connection> {
    let prefer_alternate = primary_source.is_some_and(|source| {
        candidates
            .addresses()
            .any(|address| candidates.observed_by(address) != source)
    });
    let mut attempts: FuturesUnordered<_> = candidates
        .addresses()
        .map(|address| async move {
            // 备用协商优先拨另一类候选地址，原有地址只短暂让出拨号顺序。
            if prefer_alternate && primary_source == Some(candidates.observed_by(address)) {
                sleep(SAME_SOURCE_DELAY).await;
            }
            Ok::<_, anyhow::Error>(endpoint.connect(address, SERVER_NAME)?.await?)
        })
        .collect();
    let mut last = None;
    while let Some(result) = attempts.next().await {
        match result {
            Ok(connection) => {
                if verify(&connection, pin).is_ok() {
                    return Ok(connection);
                }
                connection.close(0_u8.into(), b"identity");
            }
            Err(error) => last = Some(error),
        }
    }
    if let Some(error) = last {
        return Err(error).context("XTCP 候选地址均未建立直连");
    }
    bail!("没有可拨号的 XTCP 候选地址")
}

pub(super) async fn accept(
    endpoint: &Endpoint,
    candidates: &PeerCandidates,
    pin: Option<&str>,
) -> Result<AcceptedStream> {
    let rebound_enabled = pin.is_some() && candidates.addresses().any(|address| address.is_ipv4());
    let pin = pin.map(Arc::<str>::from);
    let known: HashSet<_> = candidates.addresses().collect();
    let mut tried = HashSet::with_capacity(known.len());
    let mut attempts = JoinSet::new();
    let mut rebound = JoinSet::new();
    let mut rebound_attempts = 0;
    loop {
        let known_open = tried.len() < known.len();
        let rebound_open = rebound_enabled && rebound_attempts < MAX_REBOUND_ATTEMPTS;
        if !known_open && !rebound_open && attempts.is_empty() && rebound.is_empty() {
            bail!("XTCP 候选地址均未确认直连");
        }
        tokio::select! {
            biased;
            result = attempts.join_next(), if !attempts.is_empty() => {
                if let Some(Ok(Ok(stream))) = result {
                    return Ok(stream);
                }
            }
            result = rebound.join_next(), if !rebound.is_empty() => {
                if let Some(Ok(Ok(stream))) = result {
                    tracing::debug!("XTCP 已验证访问端的新 IPv4 源端口");
                    return Ok(stream);
                }
            }
            incoming = endpoint.accept(), if known_open || rebound_open => {
                let incoming = incoming.context("直连套接字已关闭")?;
                let source = incoming.remote_address();
                if known.contains(&source) {
                    if tried.insert(source) {
                        attempts.spawn(accept_stream(incoming, pin.clone()));
                    } else {
                        incoming.ignore();
                    }
                } else if !rebound_open || !candidates.can_accept_rebound_ipv4(source) {
                    incoming.ignore();
                } else if !incoming.remote_address_validated() {
                    // 无状态重试验证回程可达，防止伪造来源占用握手名额。
                    let _ = incoming.retry();
                } else if rebound.len() >= MAX_ACTIVE_REBOUND {
                    incoming.ignore();
                } else {
                    rebound_attempts += 1;
                    let pin = pin.clone();
                    rebound.spawn(async move {
                        timeout(REBOUND_TIMEOUT, accept_stream(incoming, pin)).await?
                    });
                }
            }
        }
    }
}

async fn accept_stream(incoming: Incoming, pin: Option<Arc<str>>) -> Result<AcceptedStream> {
    let connection = incoming.await?;
    verify(&connection, pin.as_deref())?;
    let (tx, mut rx) = connection.accept_bi().await?;
    // 仅访问端选中的握手会继续提交业务流。
    ensure!(rx.read_u8().await? == STREAM_REQUEST, "直连数据流格式无效");
    Ok((connection, tx, rx))
}

fn verify(connection: &quinn::Connection, pin: Option<&str>) -> Result<()> {
    let Some(pin) = pin else {
        return Ok(());
    };
    let certificates = connection
        .peer_identity()
        .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
        .context("XTCP 对端未提供签发证书")?;
    let leaf = certificates.first().context("XTCP 签发证书链为空")?;
    ensure!(
        tunnel_pki::fingerprint(leaf.as_ref()) == pin,
        "XTCP 对端签发证书与本次授权不符"
    );
    Ok(())
}
