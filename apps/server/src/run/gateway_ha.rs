//! 网关只在持有运行租约时监听，存量套接字与失去租约的进程一起关闭

mod watchdog;

use super::supervisor::Recovery;
use crate::{DatabaseArgs, Driver};
use anyhow::{Context, Result, ensure};
use std::{
    future::Future,
    pin::Pin,
    time::{Duration, Instant},
};
use tokio::{sync::oneshot, task::JoinHandle, time};
use tunnel_storage::{Database, GATEWAY_LEASE_DURATION, GatewayElection, GatewayLease};
use watchdog::Watchdog;

const CLAIM_RETRY: Duration = Duration::from_secs(1);
const RENEW_INTERVAL: Duration = Duration::from_secs(2);
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
// 从请求发出时计时，留出数据库和本机时钟误差及进程退出的余量
const LOCAL_LEASE: Duration = GATEWAY_LEASE_DURATION.saturating_sub(Duration::from_secs(3));

/// 同一业务数据库的活动网关租约及节点配置
#[derive(clap::Args, Clone)]
#[group(id = "GatewayHaArgs")]
pub(super) struct Args {
    /// 共享数据库中的候选网关名称，配置后等待取得运行权再开放入口
    #[arg(long, env = "TUNNEL_GATEWAY_NODE_ID", value_parser = node_id)]
    gateway_node_id: Option<String>,
}

/// 持有当前网关代次的租约续订和失效观察句柄
pub(crate) struct LeaseGuard {
    renewal: JoinHandle<()>,
    watchdog: Watchdog,
    election: GatewayElection,
    lease: GatewayLease,
}

/// 用于查询本代次租约有效性和对外就绪状态
pub(crate) struct Readiness {
    watchdog: watchdog::Handle,
    generation: i64,
}

impl Readiness {
    /// 仅在当前网关可服务时返回活动代次编号
    pub(crate) fn active_generation(&self) -> Option<i64> {
        self.watchdog.is_ready().then_some(self.generation)
    }
}

impl Args {
    /// 返回启用高可用时的节点标识
    pub(super) fn node(&self) -> Option<&str> {
        self.gateway_node_id.as_deref()
    }

    /// 取得活动租约后才开放数据库供本代次承接业务
    pub(super) async fn open(
        self,
        config: DatabaseArgs,
        gateway_lease: &mut Option<LeaseGuard>,
        mut shutdown: Pin<&mut impl Future<Output = Result<()>>>,
        recovery: Recovery,
        cancellation: &mut Option<oneshot::Sender<()>>,
    ) -> Result<Option<Database>> {
        let node = self.gateway_node_id;
        ensure!(
            node.is_none() || !matches!(config.database, Driver::Sqlite),
            "主备候选网关需要 PostgreSQL 或 MySQL"
        );
        let (mut db, election) = match open_database(&config, recovery, shutdown.as_mut()).await? {
            Some(value) => value,
            None => return Ok(None),
        };
        let Some(election) = election else {
            return Ok(Some(db));
        };
        let label = node.as_deref().unwrap_or("standalone");
        let mut waiting = false;
        let (lease, deadline) = loop {
            let started = Instant::now();
            let attempt = tokio::select! {
                result = shutdown.as_mut() => {
                    result?;
                    return Ok(None);
                }
                result = time::timeout(QUERY_TIMEOUT, election.claim()) => result,
            }
            .context("请求网关租约超时");
            let outcome = attempt.and_then(|result| result);
            match outcome {
                Ok(Some(lease)) => break (lease, started + LOCAL_LEASE),
                Ok(None) if node.is_none() => anyhow::bail!("数据库已有运行网关"),
                Err(error) if node.is_none() => return Err(error),
                result if !waiting => {
                    if let Err(error) = result {
                        tracing::warn!(gateway_node = label, %error, "等待网关数据库租约");
                    } else {
                        tracing::info!(gateway_node = label, "等待当前网关释放运行权");
                    }
                    waiting = true;
                }
                _ => {}
            }
            tokio::select! {
                result = shutdown.as_mut() => {
                    result?;
                    return Ok(None);
                }
                _ = time::sleep(CLAIM_RETRY) => {}
            }
        };
        let watchdog = Watchdog::start(deadline, cancellation.take())?;
        let renewal = tokio::spawn(renew(
            election.clone(),
            lease.clone(),
            watchdog.handle(),
            label.to_owned(),
        ));
        *gateway_lease = Some(LeaseGuard {
            renewal,
            watchdog,
            election,
            lease: lease.clone(),
        });
        db.enter_gateway(&lease).await?;
        tracing::info!(
            gateway_node = label,
            gateway_generation = lease.generation(),
            "取得网关运行权"
        );
        Ok(Some(db))
    }
}

impl LeaseGuard {
    /// 创建供监听和指标消费的租约就绪视图
    pub(super) fn readiness(&self) -> Readiness {
        Readiness {
            watchdog: self.watchdog.handle(),
            generation: self.lease.generation(),
        }
    }

    /// 撤销当前网关就绪状态，进入受控排空
    pub(super) fn start_draining(&self) {
        self.watchdog.handle().start_draining();
    }

    /// 终止租约续订，并按退出原因决定是否主动释放数据库租约
    pub(super) fn retire(self, release: bool) {
        self.watchdog.retire();
        if !release {
            return;
        }
        let result = (|| -> Result<()> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime
                .block_on(async {
                    time::timeout(QUERY_TIMEOUT, self.election.release(&self.lease)).await
                })
                .context("释放网关运行权超时")?
        })();
        if let Err(error) = result {
            tracing::warn!(%error, "未能提前释放网关运行权，等待租约到期");
        }
    }
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        self.renewal.abort();
    }
}

async fn open_database(
    config: &DatabaseArgs,
    recovery: Recovery,
    mut shutdown: Pin<&mut impl Future<Output = Result<()>>>,
) -> Result<Option<(Database, Option<GatewayElection>)>> {
    let mut logged = false;
    loop {
        let prepare = async {
            let db = config.open().await?;
            let election = time::timeout(QUERY_TIMEOUT, db.gateway_election())
                .await
                .context("初始化网关租约超时")??;
            Ok::<_, anyhow::Error>((db, election))
        };
        let result = tokio::select! {
            result = shutdown.as_mut() => {
                result?;
                return Ok(None);
            }
            result = prepare => result,
        };
        match result {
            Ok(database) => return Ok(Some(database)),
            Err(error) if recovery != Recovery::Reopen => return Err(error),
            Err(error) if !logged => {
                tracing::warn!(%error, "等待业务数据库恢复");
                logged = true;
            }
            Err(_) => {}
        }
        tokio::select! {
            result = shutdown.as_mut() => {
                result?;
                return Ok(None);
            }
            _ = time::sleep(CLAIM_RETRY) => {}
        }
    }
}

async fn renew(
    election: GatewayElection,
    lease: GatewayLease,
    watchdog: watchdog::Handle,
    node: String,
) {
    let mut interval = time::interval_at(time::Instant::now() + RENEW_INTERVAL, RENEW_INTERVAL);
    interval.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
    let mut degraded = false;
    loop {
        interval.tick().await;
        let started = Instant::now();
        match time::timeout(QUERY_TIMEOUT, election.renew(&lease)).await {
            Ok(Ok(true)) => {
                watchdog.advance(started + LOCAL_LEASE);
                degraded = false;
            }
            Ok(Ok(false)) => {
                watchdog.invalidate();
                return;
            }
            _ if !degraded => {
                watchdog.renewal_lost();
                tracing::warn!(
                    gateway_node = node,
                    gateway_generation = lease.generation(),
                    "网关暂时无法续租"
                );
                degraded = true;
            }
            _ => {}
        }
    }
}

fn node_id(value: &str) -> Result<String> {
    ensure!(
        (1..=64).contains(&value.len())
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')),
        "候选网关名称须为 1 至 64 位字母、数字、点、中划线或下划线"
    );
    Ok(value.to_owned())
}
