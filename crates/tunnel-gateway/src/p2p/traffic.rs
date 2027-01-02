//! 在已提交的访问端控制连接上接收累计字节和结算状态

mod bandwidth;

use super::{
    RENEW_AFTER, lease, managed,
    signal::{ControlIdentity, SIGNAL_TIMEOUT, authorize_lease, send},
};
use anyhow::{Context, Result, bail, ensure};
use std::{sync::Arc, time::Duration};
use tokio::time::{Instant, sleep_until, timeout};
use tunnel_pki as pki;
use tunnel_protocol::{
    Request, Response,
    bandwidth::BandwidthLimits,
    p2p::{TRAFFIC_INTERVAL, TRAFFIC_MAX_BYTES},
};
use tunnel_session::{ActiveLink, State, Traffic, history::now_ms};
use tunnel_storage::history::{DirectReportGrant, DirectTransfer};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

const FINISH_GRACE: Duration = Duration::from_secs(4);
const MIN_SAMPLE_GAP: Duration = TRAFFIC_INTERVAL.saturating_sub(Duration::from_secs(2));

pub(super) struct Report<'a> {
    transfer: DirectTransfer<'a>,
    supported: bool,
    path: &'a str,
    /// Endpoint 入口直连的实时累计流量归属，普通客户端直连为空。
    endpoint: Option<EndpointCounters<'a>>,
    bandwidth: BandwidthLimits,
    last: Option<Instant>,
    last_totals: (u64, u64),
    opened: bool,
}

struct EndpointCounters<'a> {
    id: &'a str,
    account: Arc<Traffic>,
    route: &'a Traffic,
    attribution: Arc<Traffic>,
}

enum Recorded {
    Partial,
    Finished,
    FinishUnconfirmed,
}

impl<'a> Report<'a> {
    pub(super) fn new(
        owner: &'a str,
        access_id: Uuid,
        provider: &'a str,
        supported: bool,
        (path, bandwidth): (&'a str, BandwidthLimits),
    ) -> Self {
        Self {
            transfer: DirectTransfer {
                access_id,
                owner,
                provider,
                started_at: now_ms(),
            },
            supported,
            path,
            endpoint: None,
            bandwidth,
            last: None,
            last_totals: (0, 0),
            opened: false,
        }
    }

    pub(super) async fn with_endpoint(
        mut self,
        state: &State,
        id: &'a str,
        credential: i64,
        route: &'a Traffic,
    ) -> Self {
        self.endpoint = Some(EndpointCounters {
            id,
            account: state.traffic(self.transfer.owner).await,
            route,
            attribution: state
                .history
                .direct_traffic_at(
                    self.transfer.owner,
                    self.transfer.provider,
                    credential,
                    self.path,
                    id,
                )
                .await,
        });
        self
    }

    async fn current_revision(&self, state: &State) -> Result<i64> {
        let Some(endpoint) = &self.endpoint else {
            return state
                .db
                .mapping_applied_revision(self.transfer.owner, self.path)
                .await;
        };
        // 公网路由不使用私有映射的生效记录，须按业务编号校验其当前绑定。
        let id = tunnel_storage::PublicRoute::runtime_id(self.path).context("端点入口路径无效")?;
        let route = state
            .db
            .public_route(self.transfer.owner, id)
            .await?
            .filter(|route| {
                route.config.enabled
                    && route.config.provider == self.transfer.provider
                    && route
                        .config
                        .ingress_endpoints
                        .iter()
                        .any(|id| id == endpoint.id)
            })
            .context("端点入口已停用或重新绑定")?;
        Ok(route.revision)
    }

    async fn open(&mut self, state: &State, replay: Option<DirectReportGrant<'_>>) -> Result<()> {
        if !self.opened {
            timeout(
                SIGNAL_TIMEOUT,
                state.db.open_direct_transfer(&self.transfer, replay),
            )
            .await??;
            self.opened = true;
        }
        Ok(())
    }

    async fn record(
        &mut self,
        state: &State,
        request: Request,
        active: Option<&ActiveLink>,
    ) -> Result<Recorded> {
        let Request::P2pTraffic {
            bytes_up,
            bytes_down,
            final_sample,
        } = request
        else {
            bail!("直连信令消息无效");
        };
        let now = Instant::now();
        if !final_sample {
            // 间隔允许少量网络延迟抖动。过密的累计值由后续样本覆盖。
            if self
                .last
                .is_some_and(|previous| now.duration_since(previous) < MIN_SAMPLE_GAP)
            {
                return Ok(Recorded::Partial);
            }
            self.last = Some(now);
        }
        // 累计值以单流的运行期限限制在可汇总范围，避免恶意值使报表溢出。
        ensure!(
            bytes_up <= TRAFFIC_MAX_BYTES && bytes_down <= TRAFFIC_MAX_BYTES,
            "单条直连流量超出范围"
        );
        if let Some(endpoint) = &self.endpoint {
            let (last_up, last_down) = self.last_totals;
            ensure!(
                bytes_up >= last_up && bytes_down >= last_down,
                "Endpoint 直连累计流量倒退"
            );
            let up = usize::try_from(bytes_up - last_up)?;
            let down = usize::try_from(bytes_down - last_down)?;
            for traffic in [&*endpoint.account, endpoint.route, &*endpoint.attribution] {
                if up != 0 {
                    traffic.record_bytes(up, true, false);
                }
                if down != 0 {
                    traffic.record_bytes(down, false, false);
                }
            }
            self.last_totals = (bytes_up, bytes_down);
        }
        if let Some(active) = active {
            active.record_totals(bytes_up, bytes_down);
        }
        let persisted = async {
            self.open(state, None).await?;
            timeout(
                SIGNAL_TIMEOUT,
                state.db.record_direct_traffic(
                    &self.transfer,
                    now_ms(),
                    bytes_up as i64,
                    bytes_down as i64,
                    final_sample,
                ),
            )
            .await?
        }
        .await;
        match persisted {
            Ok(()) if final_sample => Ok(Recorded::Finished),
            Ok(()) => Ok(Recorded::Partial),
            Err(error) => {
                tracing::warn!(%error, access_id = %self.transfer.access_id, "XTCP 流量上报未入库");
                Ok(if final_sample {
                    Recorded::FinishUnconfirmed
                } else {
                    Recorded::Partial
                })
            }
        }
    }

    async fn audit_provider(&mut self, state: &State, request: Request) -> Result<()> {
        let Request::P2pTraffic {
            bytes_up,
            bytes_down,
            final_sample: true,
        } = request
        else {
            bail!("提供端只能提交直连末次核对样本");
        };
        ensure!(
            bytes_up <= TRAFFIC_MAX_BYTES && bytes_down <= TRAFFIC_MAX_BYTES,
            "单条直连核对流量超出范围"
        );
        self.open(state, None).await?;
        timeout(
            SIGNAL_TIMEOUT,
            state
                .db
                .record_direct_provider_audit(&self.transfer, (bytes_up as i64, bytes_down as i64)),
        )
        .await??;
        Ok(())
    }
}

pub(super) async fn run(
    state: &State,
    visitor: &mut Socket,
    provider: &mut Socket,
    peers: &[ControlIdentity; 2],
    (limit, mut expires_at, mut lease): (i64, i64, lease::Session<'_>),
    mut report: Report<'_>,
    (replay_traffic, provider_audit, provider_replay): (bool, bool, bool),
    (active, can_limit): (Option<ActiveLink>, bool),
) -> Result<()> {
    let mut updates = active
        .as_ref()
        .filter(|_| can_limit)
        .map(bandwidth::Updates::new);
    let read_provider = provider_audit || updates.is_some();
    let replay_until = (replay_traffic || provider_replay)
        .then(|| pki::now().saturating_add(super::replay::RETENTION_SECS));
    let opening = report
        .open(
            state,
            replay_until.map(|until| DirectReportGrant {
                visitor: &peers[0].device,
                deadline_ms: until.saturating_mul(1_000),
                limit_ms: limit.saturating_mul(1_000),
                provider_replay,
            }),
        )
        .await;
    if let Err(error) = &opening {
        tracing::warn!(%error, access_id = %report.transfer.access_id, "XTCP 流量水位未建立");
    }
    if replay_traffic {
        send(
            visitor,
            &Response::P2pReportGrant {
                replay_until: replay_until.filter(|_| opening.is_ok()),
            },
        )
        .await?;
    }
    if provider_replay {
        send(
            provider,
            &Response::P2pReportGrant {
                replay_until: replay_until.filter(|_| opening.is_ok()),
            },
        )
        .await?;
    }
    let mut renew_at = Instant::now() + RENEW_AFTER;
    let mut provider_closed = false;
    let mut visitor_closed = false;
    loop {
        tokio::select! {
            biased;
            () = ActiveLink::wait_closed(active.as_ref()) => return Ok(()),
            _ = sleep_until(renew_at) => {
                if provider_closed || visitor_closed { return Ok(()); }
                let limits = managed::limits(state, report.transfer.owner, report.path, report.transfer.provider).await;
                ensure!(limits == report.bandwidth, "XTCP 限速策略已更新，需要重新建立直连");
                expires_at = timeout(SIGNAL_TIMEOUT, authorize_lease(state, peers, limit)).await??;
                let revision = timeout(SIGNAL_TIMEOUT, report.current_revision(state)).await??;
                ensure!(revision == lease.revision(), "XTCP 映射生效版本已变化");
                let [visitor_lease, provider_lease] = lease.renew(expires_at)?;
                send(provider, &provider_lease).await?;
                send(visitor, &visitor_lease).await?;
                renew_at = Instant::now() + RENEW_AFTER;
            }
            request = wire::control_value(visitor), if !visitor_closed => {
                if let Some(request) = request? {
                    ensure!(report.supported, "未协商直连流量上报");
                    ensure!(expires_at > pki::now(), "直连授权已结束");
                    match report.record(state, request, active.as_ref()).await? {
                        Recorded::Partial => continue,
                        Recorded::Finished => {
                            let _ = send(visitor, &Response::P2pTrafficRecorded).await;
                        }
                        Recorded::FinishUnconfirmed => (),
                    }
                }
                if provider_closed || !provider_audit { return Ok(()); }
                visitor_closed = true;
                renew_at = Instant::now() + FINISH_GRACE;
            }
            request = async {
                if read_provider {
                    return wire::control_value::<Request>(provider).await;
                }
                while wire::control_peer(provider).await? {}
                Ok(None)
            }, if !provider_closed => {
                if let Some(request) = request? {
                    ensure!(expires_at > pki::now(), "直连核对授权已结束");
                    if let Request::P2pLinkBandwidthApplied { sequence } = request {
                        updates.as_mut().context("未协商 XTCP 链路限速")?.confirm(sequence)?;
                        continue;
                    }
                    ensure!(provider_audit, "未协商 XTCP 提供端流量核对");
                    match report.audit_provider(state, request).await {
                        Ok(()) => { let _ = send(provider, &Response::P2pTrafficRecorded).await; }
                        Err(error) => {
                            tracing::warn!(%error, access_id = %report.transfer.access_id, "XTCP 提供端核对样本未入库");
                        }
                    }
                }
                if visitor_closed || !report.supported { return Ok(()); }
                provider_closed = true;
                renew_at = Instant::now() + FINISH_GRACE;
            }
            limits = bandwidth::Updates::next(updates.as_mut()), if !provider_closed => {
                let limits = limits?;
                if let Some(updates) = &mut updates {
                    updates.send(provider, limits).await?;
                }
            }
        }
    }
}
