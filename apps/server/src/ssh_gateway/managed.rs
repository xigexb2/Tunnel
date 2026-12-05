//! SSH 网关的本地文件模式及平台授权快照更新。

use std::{collections::HashSet, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use russh::keys::{HashAlg, PrivateKey, ssh_key::Fingerprint};
use tokio::time::{MissedTickBehavior, interval, timeout};
use tunnel_storage::Database;

use super::{
    SshGatewayArgs,
    config::{self, UsersConfig},
    policy::Policy,
    reload,
};

const REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_FORWARD_PORTS: usize = 4096;

/// 标识授权策略来自本地文件还是管理侧动态配置
pub(super) enum Source {
    File {
        path: PathBuf,
        listen: SocketAddr,
        fingerprint: Fingerprint,
        bytes: Arc<[u8]>,
    },
    Platform {
        database: Box<Database>,
        endpoints: HashSet<SocketAddr>,
    },
}

/// 按启动参数打开本地或托管的 SSH 策略并读取主机私钥
pub(super) async fn open_policy(
    args: &SshGatewayArgs,
) -> Result<(PrivateKey, UsersConfig, Source)> {
    let listen = args.listen;
    if args.managed_host_key.is_none() {
        let path = tunnel_config::select(args.config.clone(), "ssh-gateway.yml")?
            .context("请提供 SSH 网关授权配置或平台授权主机私钥")?;
        return tokio::task::spawn_blocking(move || {
            let bytes = config::read_policy_file(&path)?;
            let (key, users) = config::parse(&path, listen, &bytes)?;
            let fingerprint = key.fingerprint(HashAlg::Sha256);
            let source = Source::File {
                path,
                listen,
                fingerprint,
                bytes: bytes.into(),
            };
            Ok((key, users, source))
        })
        .await
        .context("加载 SSH 网关启动配置")?;
    }

    let host_key = args
        .managed_host_key
        .clone()
        .context("请配置 SSH 主机私钥")?;
    let ip = args
        .managed_forward_bind
        .context("请配置平台 SSH 反向绑定地址")?;
    ensure!(
        args.managed_forward_ports.len() <= MAX_FORWARD_PORTS,
        "平台 SSH 端口配置数量超限"
    );
    let mut endpoints = HashSet::with_capacity(args.managed_forward_ports.len());
    for &port in &args.managed_forward_ports {
        let endpoint = SocketAddr::new(ip, port);
        ensure!(
            config::valid_endpoint(endpoint) && !config::conflicts(endpoint, listen),
            "平台 SSH 反向地址无效或与认证入口冲突：{endpoint}"
        );
        ensure!(endpoints.insert(endpoint), "平台 SSH 反向端口重复：{port}");
    }
    ensure!(!endpoints.is_empty(), "请配置至少一个平台 SSH 反向端口");
    let key = tokio::task::spawn_blocking(move || config::read_host_key(&host_key))
        .await
        .context("加载 SSH 网关主机私钥任务异常结束")??;
    let database = args.database.open().await?;
    let users = read_platform(&database, &endpoints).await?;
    Ok((
        key,
        users,
        Source::Platform {
            database: Box::new(database),
            endpoints,
        },
    ))
}

impl Source {
    /// 观察当前策略来源的变更并发布已校验的授权配置
    pub(super) async fn watch(self, policy: Arc<Policy>) -> Result<()> {
        match self {
            Self::File {
                path,
                listen,
                fingerprint,
                bytes,
            } => reload::run(path, listen, fingerprint, policy, bytes).await,
            Self::Platform {
                database,
                endpoints,
            } => update_platform(*database, endpoints, policy).await,
        }
    }
}

async fn read_platform(
    database: &Database,
    endpoints: &HashSet<SocketAddr>,
) -> Result<UsersConfig> {
    let active = timeout(QUERY_TIMEOUT, database.ssh_gateway_identities(true))
        .await
        .context("读取平台 SSH 授权超时")??;
    let mut users = UsersConfig::new();
    let ip = endpoints
        .iter()
        .next()
        .context("缺少平台 SSH 反向地址")?
        .ip();
    for identity in active {
        let allowed: HashSet<_> = identity
            .ports
            .into_iter()
            .map(|port| SocketAddr::new(ip, port))
            .filter(|endpoint| endpoints.contains(endpoint))
            .collect();
        if !allowed.is_empty() {
            users.insert(
                identity.owner,
                config::managed_user(&identity.public_key, allowed)?,
            );
        }
    }
    Ok(users)
}

async fn update_platform(
    database: Database,
    endpoints: HashSet<SocketAddr>,
    policy: Arc<Policy>,
) -> Result<()> {
    let mut refresh = interval(REFRESH_INTERVAL);
    refresh.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut last = None;
    loop {
        refresh.tick().await;
        match read_platform(&database, &endpoints).await {
            Ok(users) => {
                policy.replace(users);
                if last.take().is_some() {
                    tracing::info!("已恢复平台 SSH 授权快照");
                }
            }
            Err(error) => {
                // 平台权限状态无法刷新时撤销旧许可及其存量转发。
                policy.replace(UsersConfig::new());
                let summary = error.to_string();
                if last.as_ref() != Some(&summary) {
                    tracing::warn!(%error, "已关闭平台 SSH 授权");
                    last = Some(summary);
                }
            }
        }
    }
}
