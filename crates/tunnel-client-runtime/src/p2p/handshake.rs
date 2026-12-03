//! 在已授权的少量候选地址之间选择通过双向认证的 QUIC 路径

use super::{STREAM_REQUEST, identity::SERVER_NAME, probe::PeerCandidates};
use anyhow::{Context, Result, bail, ensure};
use futures_util::{StreamExt, stream::FuturesUnordered};
use quinn::{Endpoint, RecvStream, SendStream};
use rustls::pki_types::CertificateDer;
use std::{collections::HashSet, sync::Arc, time::Duration};
use tokio::{io::AsyncReadExt, task::JoinSet, time::sleep};

const SAME_SOURCE_DELAY: Duration = Duration::from_millis(75);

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
) -> Result<(quinn::Connection, SendStream, RecvStream)> {
    let pin = pin.map(Arc::<str>::from);
    let limit = candidates.addresses().count();
    let mut tried = HashSet::with_capacity(limit);
    let mut attempts = JoinSet::new();
    loop {
        if tried.len() == limit && attempts.is_empty() {
            bail!("XTCP 候选地址均未确认直连");
        }
        tokio::select! {
            biased;
            result = attempts.join_next(), if !attempts.is_empty() => {
                if let Some(Ok(Ok(stream))) = result {
                    return Ok(stream);
                }
            }
            incoming = endpoint.accept(), if tried.len() < limit => {
                let incoming = incoming.context("直连套接字已关闭")?;
                let source = incoming.remote_address();
                if !candidates.addresses().any(|address| address == source) || !tried.insert(source) {
                    incoming.ignore();
                    continue;
                }
                let pin = pin.clone();
                attempts.spawn(async move {
                    let connection = incoming.await?;
                    verify(&connection, pin.as_deref())?;
                    let (tx, mut rx) = connection.accept_bi().await?;
                    // 仅访问端选中的握手会继续提交业务流。
                    ensure!(rx.read_u8().await? == STREAM_REQUEST, "直连数据流格式无效");
                    Ok::<_, anyhow::Error>((connection, tx, rx))
                });
            }
        }
    }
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
