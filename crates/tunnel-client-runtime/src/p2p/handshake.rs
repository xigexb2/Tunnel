//! 在已授权的少量候选地址之间选择通过双向认证的 QUIC 路径

use super::{STREAM_REQUEST, identity::SERVER_NAME, probe::PeerCandidates};
use anyhow::{Context, Result, bail, ensure};
use futures_util::{StreamExt, stream::FuturesUnordered};
use quinn::{Endpoint, RecvStream, SendStream};
use std::collections::HashSet;
use tokio::{io::AsyncReadExt, task::JoinSet};

pub(super) async fn connect(
    endpoint: &Endpoint,
    candidates: &PeerCandidates,
) -> Result<quinn::Connection> {
    let mut attempts: FuturesUnordered<_> = candidates
        .addresses()
        .filter_map(|address| endpoint.connect(address, SERVER_NAME).ok())
        .collect();
    let mut last = None;
    while let Some(result) = attempts.next().await {
        match result {
            Ok(connection) => return Ok(connection),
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
) -> Result<(SendStream, RecvStream)> {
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
                attempts.spawn(async move {
                    let connection = incoming.await?;
                    let (tx, mut rx) = connection.accept_bi().await?;
                    // 仅访问端选中的握手会继续提交业务流。
                    ensure!(rx.read_u8().await? == STREAM_REQUEST, "直连数据流格式无效");
                    Ok::<_, anyhow::Error>((tx, rx))
                });
            }
        }
    }
}
