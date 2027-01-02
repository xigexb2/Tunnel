//! 约束入口快照的授权代次、截止时间及真实端口状态报告。
//!
//! 创建时间：2027-01-02T23:11:01+08:00
//! 版本：0.0.10
//! 作者：xigexb

use anyhow::{Context, Result, ensure};
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::Instant;
use tunnel_protocol::{
    endpoint_ingress::{Applied, AppliedStatus, Config, Kind},
    endpoint_port_status::{Entry, Protocol, Report},
};
use uuid::Uuid;

/// 即使节点时钟滞后，当前控制快照最多也只能授权本地入口三十秒。
const MAX_LOCAL_LEASE: Duration = Duration::from_secs(30);

/// 在协议允许的最大租期和时钟偏差内，拒绝重连前的旧授权倒灌。
#[derive(Default)]
pub(super) struct GrantHistory {
    retired: HashMap<Uuid, Instant>,
    latest: Option<(Uuid, u64)>,
}

/// 每个有效授权持有一份完整快照，绝对到期时间只转换一次。
pub(super) struct Lease {
    pub(super) config: Config,
    pub(super) deadline: Instant,
}

impl GrantHistory {
    /// 同一授权的序号必须单调。服务器重连新签的授权从自己的首个序号开始。
    pub(super) fn check(&mut self, config: &Config, current: Option<&Lease>) -> Result<Instant> {
        config.validate().context("校验 Endpoint 入口配置")?;
        let mut ids = HashSet::new();
        let mut ports = HashSet::new();
        for route in &config.routes {
            ensure!(ids.insert(route.id), "Endpoint 入口编号重复");
            ensure!(
                ports.insert((route.listen.port(), protocol(route.kind))),
                "同一端口协议不能对应多个状态"
            );
        }
        let now = Instant::now();
        let remaining = (UNIX_EPOCH + Duration::from_secs(config.expires_at.try_into()?))
            .duration_since(SystemTime::now())
            .context("Endpoint 入口授权已过期")?;
        let ttl = Duration::from_secs(config.lease_seconds.into()).min(MAX_LOCAL_LEASE);
        let deadline = now + remaining.min(ttl);
        self.retired.retain(|_, until| *until > now);
        ensure!(
            !self.retired.contains_key(&config.grant),
            "Endpoint 入口授权已被替换"
        );
        if let Some((grant, sequence)) = self.latest {
            if grant != config.grant {
                // 绝对时钟滞后时，本地计时器可能先于帧内的绝对时间到期。
                let ttl = Duration::from_secs(tunnel_protocol::endpoint_ingress::MAX_LEASE_SECONDS);
                self.retired.insert(grant, now + ttl + MAX_LOCAL_LEASE);
            } else {
                ensure!(config.sequence >= sequence, "Endpoint 入口配置序号倒退");
                if config.sequence == sequence {
                    let previous = current.context("Endpoint 入口租约失效后需要新序号")?;
                    ensure!(
                        config.digest == previous.config.digest,
                        "Endpoint 入口配置序号与摘要不匹配"
                    );
                    // 重复帧只允许重发状态，不能因设备时钟回拨延长原有租约。
                    return Ok(deadline.min(previous.deadline));
                }
            }
        }
        self.latest = Some((config.grant, config.sequence));
        Ok(deadline)
    }
}

impl Lease {
    /// 报告只覆盖剩余租期，服务器仍需按同一份快照的绝对到期时间截断。
    pub(super) fn report(&self, entries: Vec<Entry>) -> Report {
        let seconds = self.deadline.saturating_duration_since(Instant::now());
        let lease_seconds = seconds.as_secs() + u64::from(seconds.subsec_nanos() != 0);
        Report {
            revision: self.config.revision.clone(),
            sequence: self.config.sequence,
            digest: self.config.digest.clone(),
            lease_seconds: lease_seconds.clamp(1, self.config.lease_seconds.into()) as u8,
            entries,
        }
    }
}

/// 回执引用原始快照，禁止用上一份已应用的授权替代失败快照的标识。
pub(super) fn receipt(config: &Config, status: AppliedStatus, reason: Option<&str>) -> Applied {
    Applied {
        grant: config.grant,
        revision: config.revision.clone(),
        sequence: config.sequence,
        digest: config.digest.clone(),
        status,
        reason: reason.map(str::to_owned),
    }
}

/// 端口归属使用本地实际监听的传输协议，与后端回源协议无关。
pub(super) fn protocol(kind: Kind) -> Protocol {
    match kind {
        Kind::Tcp | Kind::Tls | Kind::Http | Kind::Https | Kind::Ws | Kind::Wss => Protocol::Tcp,
        Kind::Udp | Kind::TlsUdp | Kind::Http3 | Kind::Quic => Protocol::Udp,
    }
}
