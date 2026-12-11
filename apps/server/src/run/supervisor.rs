//! 在恢复和 CA 材料切换前回收业务运行时。

use super::{RunArgs, generation, signal};
use crate::{Driver, backup::Backup};
use anyhow::{Context, Result, ensure};
use std::{collections::HashMap, future::Future, sync::Arc};
use tokio::{
    runtime,
    sync::{Mutex, watch},
};
use tunnel_notifications::NotificationWorker;
use tunnel_session::LoginSession;
use tunnel_storage::{Backend, GatewayDatabaseGuard};

/// 处理本机退出信号及维护任务，运行权覆盖整个进程的业务与维护窗口
pub(crate) fn supervise(args: RunArgs) -> Result<()> {
    // 独立运行时在业务运行时回收期间继续接收退出信号并监视数据库锁。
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
    // 在维护回收业务连接时继续挡住使用同一 SQLite 数据卷的第二个网关。
    let _sqlite_gateway = if matches!(args.database.database, Driver::Sqlite) {
        Some(signals.block_on(tunnel_storage_sqlite::lock_gateway(
            &args.database.data.resolve()?,
        ))?)
    } else {
        None
    };
    let database_guard = match args.database.database {
        Driver::Sqlite => None,
        Driver::Postgres => Some(signals.block_on(GatewayDatabaseGuard::acquire(
            args.database.connection_url()?,
            Backend::Postgres,
        ))?),
        Driver::Mysql => Some(signals.block_on(GatewayDatabaseGuard::acquire(
            args.database.connection_url()?,
            Backend::Mysql,
        ))?),
    };
    let backup = Backup::open(args.database.clone())?;
    let mut previous_materials = None;
    let sessions = Arc::new(Mutex::new(HashMap::new()));
    loop {
        if let Some(guard) = &database_guard {
            guard.ensure_owned()?;
        }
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
        if let Some(id) = backup.interrupted_restore()? {
            // 在重新开放监听前续办恢复，旧登录会话不能跨越数据库替换。
            signals.block_on(sessions.lock()).clear();
            signals.block_on(backup.process_restore(id))?;
        }
        let mut shutdown_notifications = None;
        let result = run_generation(
            args.clone(),
            shutdown,
            database_guard.as_ref(),
            backup.clone(),
            sessions.clone(),
            &mut shutdown_notifications,
        );
        if let Some(guard) = &database_guard {
            signals.block_on(async {
                let drained = guard.drain_database().await;
                // 业务运行时已销毁。独立检查避免将仍可连接的数据库误报为不可用。
                if let Some(notifications) = shutdown_notifications
                    && guard.ensure_owned().is_err()
                    && !guard.database_reachable().await
                {
                    notifications.send_database_fault().await;
                }
                drained
            })?;
        }
        match result? {
            generation::Exit::Shutdown => return Ok(()),
            generation::Exit::ReopenForCompatibility => {
                tracing::info!("兼容客户端设置已更新，重新打开入口");
            }
            generation::Exit::Restore(id) => {
                if let Some(guard) = &database_guard {
                    guard.ensure_owned()?;
                }
                signals.block_on(sessions.lock()).clear();
                signals.block_on(backup.process_restore(id))?;
            }
            generation::Exit::ReopenForMaterials(generation) => {
                ensure!(
                    previous_materials.as_ref() != Some(&generation),
                    "网关重复请求加载同一 CA 材料代次"
                );
                tracing::info!(material_generation = %generation, "旧网关运行时已回收，重新打开监听并加载 CA 材料");
                previous_materials = Some(generation);
            }
        }
    }
}

/// 本次监听关闭后销毁整个业务运行时，确保每次维护前回收所有分离任务
fn run_generation(
    args: RunArgs,
    shutdown: impl Future<Output = Result<()>>,
    database_guard: Option<&GatewayDatabaseGuard>,
    backup: Arc<Backup>,
    sessions: Arc<Mutex<HashMap<String, LoginSession>>>,
    shutdown_notifications: &mut Option<Arc<NotificationWorker>>,
) -> Result<generation::Exit> {
    let runtime = runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("启动网关运行时失败")?;
    runtime.block_on(async {
        let wait_lost = async {
            match database_guard {
                Some(guard) => guard.wait_lost().await,
                None => std::future::pending().await,
            }
        };
        let mut shutdown = std::pin::pin!(shutdown);
        tokio::select! {
            biased;
            result = wait_lost => {
                result?;
                anyhow::bail!("外部数据库单实例锁监视已结束")
            }
            result = generation::run(args, database_guard, shutdown.as_mut(), backup, sessions, shutdown_notifications) => result,
        }
    })
}
