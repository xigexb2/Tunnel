//! 只发布与已授权设备和已确认探测关联的候选地址

use super::{Peer, signal::send};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::HashMap,
    env,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};
use tokio::{fs::File, io::AsyncReadExt};
use tunnel_protocol::{
    Request, Response,
    p2p::{CandidateReport, usable_alternate},
};
use tunnel_transport as wire;
use uuid::Uuid;

const POLICY_FILE: &str = "TUNNEL_SERVER_P2P_ASSISTED_FILE";
const POLICY_FILE_LEGACY: &str = "TUNNEL_P2P_ASSISTED_FILE";
const MAX_POLICY_BYTES: usize = 64 * 1024;
const MAX_DEVICE_ADDRESSES: usize = 8;

#[derive(Default)]
pub(super) struct CandidatePolicy(HashMap<Uuid, Vec<IpAddr>>);

impl CandidatePolicy {
    pub(super) async fn load() -> Result<Self> {
        let Some(path) = policy_path()? else {
            return Ok(Self::default());
        };
        let file = File::open(PathBuf::from(path))
            .await
            .context("打开 XTCP 辅助地址授权文件")?;
        ensure!(
            file.metadata().await?.is_file(),
            "XTCP 辅助地址授权需要普通文件"
        );
        let mut bytes = Vec::new();
        file.take((MAX_POLICY_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .await
            .context("读取 XTCP 辅助地址授权文件")?;
        ensure!(bytes.len() <= MAX_POLICY_BYTES, "XTCP 辅助地址授权文件过大");
        let policies: HashMap<Uuid, Vec<IpAddr>> = serde_json::from_slice(&bytes)
            .context("XTCP 辅助地址授权格式应为设备 ID 到 IP 地址列表的映射")?;
        for addresses in policies.values() {
            ensure!(
                !addresses.is_empty()
                    && addresses.len() <= MAX_DEVICE_ADDRESSES
                    && addresses
                        .iter()
                        .all(|ip| usable_alternate(SocketAddr::new(*ip, 1024))),
                "XTCP 辅助地址授权包含无效的 IP 或地址数超过限制"
            );
        }
        Ok(Self(policies))
    }

    pub(super) fn select(
        &self,
        peer: &Peer,
        primary: SocketAddr,
        report: CandidateReport,
    ) -> CandidateReport {
        let approved = peer
            .device
            .id
            .parse::<Uuid>()
            .ok()
            .and_then(|id| self.0.get(&id));
        let includes =
            |address: SocketAddr| approved.is_some_and(|ips| ips.contains(&address.ip()));
        let eligible = |address: &SocketAddr| {
            *address != primary
                && address.is_ipv4() == primary.is_ipv4()
                && usable_alternate(*address)
        };
        let accepted = CandidateReport {
            reflexive: report.reflexive.filter(|address| {
                eligible(address) && (address.ip() == primary.ip() || includes(*address))
            }),
            assisted: report
                .assisted
                .filter(|address| eligible(address) && includes(*address)),
        };
        if report.reflexive.is_some() || report.assisted.is_some() {
            tracing::debug!(
                device = %peer.device.id,
                stun_reported = report.reflexive.is_some(),
                assisted_reported = report.assisted.is_some(),
                stun_accepted = accepted.reflexive.is_some(),
                assisted_accepted = accepted.assisted.is_some(),
                "XTCP 附加候选地址授权"
            );
        }
        accepted
    }
}

fn policy_path() -> Result<Option<std::ffi::OsString>> {
    let canonical = env::var_os(POLICY_FILE);
    let legacy = env::var_os(POLICY_FILE_LEGACY);
    ensure!(
        canonical.is_none() || legacy.is_none(),
        "{POLICY_FILE} 与 {POLICY_FILE_LEGACY} 不能同时设置"
    );
    Ok(canonical.or(legacy))
}

pub(super) async fn request(peer: &mut Peer, endpoint: SocketAddr, ticket: Uuid) -> Result<()> {
    let response = if peer.candidates {
        Response::P2pProbeCandidates { endpoint, ticket }
    } else {
        Response::P2pProbe { endpoint, ticket }
    };
    send(&mut peer.socket, &response).await
}

pub(super) async fn receive(peer: &mut Peer) -> Result<CandidateReport> {
    if !peer.candidates {
        return Ok(CandidateReport::default());
    }
    match wire::receive(&mut peer.socket).await? {
        Request::P2pCandidates { report } => Ok(report),
        _ => bail!("XTCP 候选地址应答无效"),
    }
}
