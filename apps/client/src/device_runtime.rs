//! 由已认证控制连接启停设备扩展，置换监听前校验设备素材

use crate::audit;
use anyhow::{Context, Result, ensure};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant, sleep_until},
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::device_extensions::{
    AssetArea, Config as ExtensionConfig, LEASE_SECONDS, VirtualNetwork,
};

#[path = "config/plugins.rs"]
mod plugins;
#[path = "config/virtual_net.rs"]
mod virtual_net;

struct Running {
    config: ExtensionConfig,
    deadline: Instant,
    tasks: ExtensionTasks,
}

struct ExtensionTasks {
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<()>>,
}

impl Drop for ExtensionTasks {
    fn drop(&mut self) {
        self.stop.take();
    }
}

impl Running {
    async fn stop(mut self) {
        if let Some(stop) = self.tasks.stop.take() {
            let _ = stop.send(());
        }
        // 任务结束前等待各监听和 TUN 接口的析构完成。
        let _ = (&mut self.tasks.task).await;
    }
}

/// 只在控制连接下发的租约内运行扩展。通道关闭或租约过期时回收监听和 TUN 接口
pub(crate) async fn serve(
    mut configs: watch::Receiver<Option<ExtensionConfig>>,
    receipts: mpsc::Sender<(uuid::Uuid, String, bool)>,
    control: Config,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
) -> Result<()> {
    let mut current: Option<Running> = None;
    loop {
        let selected = tokio::select! {
            biased;
            changed = configs.changed() => {
                if changed.is_err() {
                    if let Some(running) = current.take() {
                        running.stop().await;
                    }
                    return Ok(());
                }
                configs.borrow_and_update().clone()
            }
            () = expired(current.as_ref()) => None,
        };
        let Some(config) = selected else {
            if let Some(running) = current.take() {
                let session = running.config.session;
                let revision = running.config.revision.clone();
                running.stop().await;
                let _ = receipts.try_send((session, revision, false));
            }
            continue;
        };
        let session = config.session;
        let revision = config.revision.clone();
        let result = install(&mut current, config, &control, identity.clone()).await;
        if let Err(error) = &result {
            audit::failure(
                "client",
                &control.endpoint,
                "device_extension.apply",
                "failure",
                &format!("session={session} revision={revision} error={error:#}"),
            );
        } else {
            audit::success(
                "client",
                &control.endpoint,
                "device_extension.apply",
                &format!("session={session} revision={revision}"),
            );
        }
        let _ = receipts.try_send((session, revision, result.is_ok()));
    }
}

async fn expired(current: Option<&Running>) {
    match current {
        Some(running) => sleep_until(running.deadline).await,
        None => std::future::pending().await,
    }
}

async fn install(
    current: &mut Option<Running>,
    config: ExtensionConfig,
    control: &Config,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
) -> Result<()> {
    ensure!(
        (1..=LEASE_SECONDS).contains(&config.lease_seconds),
        "设备扩展租约无效"
    );
    let deadline = Instant::now() + Duration::from_secs(config.lease_seconds);
    if let Some(running) = current.as_mut()
        && running.config.session == config.session
        && running.config.revision == config.revision
        && running.config.profile == config.profile
        && running.config.visitor_grant == config.visitor_grant
        && running.config.visitor_routes == config.visitor_routes
        && !running.tasks.task.is_finished()
    {
        running.deadline = deadline;
        return Ok(());
    }
    // 同一端口的替换先校验素材，再回收旧监听并绑定新配置。
    let prepare_until = current
        .as_ref()
        .map_or(deadline, |old| old.deadline.min(deadline));
    let prepared = tokio::time::timeout_at(prepare_until, prepare(&config, control)).await??;
    let previous = match current.take() {
        Some(running) => {
            let recovery = (running.config.clone(), running.deadline);
            running.stop().await;
            Some(recovery)
        }
        None => None,
    };
    match tokio::time::timeout_at(deadline, activate(prepared, identity.clone())).await {
        Ok(Ok(tasks)) => {
            *current = Some(Running {
                config,
                deadline,
                tasks,
            });
            Ok(())
        }
        failed => {
            if let Some((config, deadline)) = previous
                && deadline > Instant::now()
                && let Ok(Ok(tasks)) = tokio::time::timeout_at(deadline, async {
                    activate(prepare(&config, control).await?, identity).await
                })
                .await
            {
                *current = Some(Running {
                    config,
                    deadline,
                    tasks,
                });
            }
            failed?.map(|_| ())
        }
    }
}

struct Prepared {
    plugins: plugins::Plugins,
    vnet: virtual_net::Prepared,
    control: Config,
}

async fn prepare(config: &ExtensionConfig, control: &Config) -> Result<Prepared> {
    config.profile.validate()?;
    let mut profile = config.profile.clone();
    let root = tokio::fs::canonicalize(&control.directory).await?;
    let assets = root.join("plugin-assets");
    for plugin in &mut profile.plugins {
        for (area, path) in plugin.assets_mut() {
            *path = resolve(&assets, area, path).await?;
        }
    }
    for endpoint in &mut profile.virtual_networks {
        match endpoint {
            VirtualNetwork::Provider { key_file, .. }
            | VirtualNetwork::Visitor { key_file, .. } => {
                *key_file = resolve(&assets, AssetArea::Secret, key_file).await?;
            }
        }
    }
    let protected = [root.join("current.json")];
    let listeners = std::collections::HashSet::new();
    let plugins =
        plugins::Plugins::prepare(&mut profile.plugins, &root, &listeners, &protected).await?;
    let vnet = virtual_net::Prepared::load(
        &profile.virtual_networks,
        &config.visitor_routes,
        config.visitor_grant,
    )
    .await?;
    Ok(Prepared {
        plugins,
        vnet,
        control: control.clone(),
    })
}

async fn resolve(assets: &Path, area: AssetArea, reference: &Path) -> Result<PathBuf> {
    tunnel_protocol::device_extensions::validate_asset(reference)?;
    let directory = assets.join(area.directory());
    ensure!(
        tokio::fs::canonicalize(&directory).await? == directory,
        "设备素材目录需要实际目录"
    );
    let path = tokio::fs::canonicalize(directory.join(reference)).await?;
    ensure!(path.starts_with(&directory), "设备素材超出工作目录");
    Ok(path)
}

async fn activate(
    prepared: Prepared,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
) -> Result<ExtensionTasks> {
    let plugins = prepared.plugins.bind().await?;
    let vnet = prepared.vnet.bind()?;
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut jobs = JoinSet::new();
        plugins::Plugins::spawn(plugins, &mut jobs);
        vnet.spawn(prepared.control, identity, &mut jobs);
        let result = tokio::select! {
            _ = stopped => Ok(()),
            result = jobs.join_next(), if !jobs.is_empty() => {
                match result {
                    Some(Ok(result)) => result,
                    Some(Err(error)) => Err(error).context("设备扩展任务异常结束"),
                    None => Ok(()),
                }
            }
        };
        jobs.shutdown().await;
        result
    });
    Ok(ExtensionTasks {
        stop: Some(stop),
        task,
    })
}
