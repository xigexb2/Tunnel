//! 监督每代网关运行时，在旧代彻底回收后重新竞选。

use super::{RunArgs, gateway_ha::LeaseGuard, generation, signal};
use crate::backup::Backup;
use anyhow::{Context, Result, ensure};
use std::{future::Future, path::Path, sync::Arc};
use tokio::{
    runtime,
    sync::{oneshot, watch},
};
use tunnel_logging::ProcessLog;

/// 监督器为下一个代次指定的安全材料恢复要求
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Recovery {
    Disabled,
    Candidate,
    Reopen,
}

enum Outcome {
    Finished(Result<generation::Exit>),
    LeaseExpired,
}

/// 处理每次网关代次退出，确保释放资源后再执行备份、恢复或重新启动
pub(crate) fn supervise(args: RunArgs, logs: &Path, log: &ProcessLog) -> Result<()> {
    let clustered = args.gateway_ha.node().is_some();
    let backup = if clustered {
        Backup::ensure_cluster_ready(&args.database)?;
        None
    } else {
        Some(Backup::open(args.database.clone(), logs)?)
    };
    // 信号订阅保持独立于业务运行时，避免代次切换期间丢失退出信号。
    let signals = runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .context("启动服务退出信号监听失败")?;
    let (stop, stopped) = watch::channel(None);
    signals.spawn(async move {
        let _ = stop.send(Some(
            signal::shutdown().await.map_err(|error| error.to_string()),
        ));
    });
    let mut recovery = if clustered {
        Recovery::Candidate
    } else {
        Recovery::Disabled
    };
    let mut previous_materials = None;
    let sessions = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    loop {
        let mut signal = stopped.clone();
        let shutdown = async move {
            let result = signal
                .wait_for(Option::is_some)
                .await
                .context("服务退出信号监听已结束")?;
            match result.as_ref().context("服务退出信号结果缺失")? {
                Ok(()) => Ok(()),
                Err(error) => Err(anyhow::anyhow!("{error}")),
            }
        };
        if let Some(backup) = &backup
            && let Some(job) = backup.interrupted_restore()
        {
            // 在重新打开监听前续办恢复，旧登录会话不能跨越数据库替换。
            signals.block_on(sessions.lock()).clear();
            signals.block_on(backup.process(job, log))?;
        }
        match run_generation(
            args.clone(),
            shutdown,
            recovery,
            backup.clone(),
            sessions.clone(),
        )? {
            Outcome::Finished(result) => match result? {
                generation::Exit::Shutdown => return Ok(()),
                generation::Exit::Backup(job) => {
                    let backup = backup.as_ref().context("备份服务未启用")?;
                    if matches!(job, crate::backup::Job::Restore(_)) {
                        signals.block_on(sessions.lock()).clear();
                    }
                    signals.block_on(backup.process(job, log))?;
                }
                generation::Exit::ReopenForMaterials(generation) => {
                    ensure!(
                        previous_materials.as_ref() != Some(&generation),
                        "网关重复请求加载同一 CA 材料代次"
                    );
                    tracing::info!(material_generation = %generation, "旧网关运行代次已回收，重新打开监听并加载 CA 材料");
                    previous_materials = Some(generation);
                    if recovery != Recovery::Disabled {
                        recovery = Recovery::Reopen;
                    }
                }
            },
            Outcome::LeaseExpired => {
                if let Some(result) = stopped.borrow().as_ref() {
                    return result
                        .as_ref()
                        .map(|_| ())
                        .map_err(|error| anyhow::anyhow!("{error}"));
                }
                recovery = Recovery::Reopen;
                tracing::warn!("旧网关代次已全部回收，等待数据库恢复并重新竞选");
            }
        }
        // 主备重新竞选前清除旧会话，避免回切时复用此前活动代次签发的授权
        if recovery != Recovery::Disabled {
            signals.block_on(sessions.lock()).clear();
        }
    }
}

fn run_generation(
    args: RunArgs,
    shutdown: impl Future<Output = Result<()>>,
    recovery: Recovery,
    backup: Option<Arc<Backup>>,
    sessions: Arc<
        tokio::sync::Mutex<std::collections::HashMap<String, tunnel_session::LoginSession>>,
    >,
) -> Result<Outcome> {
    let runtime = runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("启动网关运行时失败")?;
    let mut lease = None::<LeaseGuard>;
    let (expire, expired) = oneshot::channel();
    let mut cancellation = (recovery != Recovery::Disabled).then_some(expire);
    let outcome = runtime.block_on(async {
        let mut shutdown = std::pin::pin!(shutdown);
        if recovery == Recovery::Disabled {
            return Outcome::Finished(
                generation::run(args, &mut lease, shutdown.as_mut(), recovery, &mut cancellation, backup, sessions)
                    .await,
            );
        }
        tokio::select! {
            biased;
            Ok(()) = expired => Outcome::LeaseExpired,
            result = generation::run(args, &mut lease, shutdown.as_mut(), recovery, &mut cancellation, backup, sessions) => {
                Outcome::Finished(result)
            }
        }
    });

    // 丢弃整代运行时以回收分离任务和套接字，独立看门狗同时守住硬截止。
    drop(runtime);
    if let Some(lease) = lease {
        lease.retire(matches!(outcome, Outcome::Finished(_)));
    }
    Ok(outcome)
}
