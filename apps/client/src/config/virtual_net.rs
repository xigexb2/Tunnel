//! 准备网关下发的 TUN 接口及对应控制授权

use anyhow::{Context, Result, ensure};
use std::{collections::HashSet, net::SocketAddr, path::Path, sync::Arc};
use tokio::{fs::File, io::AsyncReadExt, sync::watch, task::JoinSet};
use tunnel_client_runtime::plugins::virtual_net::{self, Addresses, Network};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::{
    device_extensions::VirtualNetwork,
    managed_visitors::{Kind, Route},
};
use uuid::Uuid;
use zeroize::Zeroizing;

enum Role {
    Provider(SocketAddr),
    Visitor {
        path: String,
        endpoint: String,
        grant: Uuid,
    },
}

/// 已经核对设备密钥和访客授权、尚未分配接口的虚拟网络
#[derive(Default)]
pub struct Prepared(Vec<(Network, Role)>);

impl Prepared {
    /// 校验虚拟端点和网关下发的路由授权，并有界加载密钥
    pub async fn load(
        config: &[VirtualNetwork],
        routes: &[Route],
        grant: Option<Uuid>,
    ) -> Result<Self> {
        if !config.is_empty() {
            virtual_net::validate_platform()?;
        }

        let mut addresses = HashSet::new();
        let mut entries = Vec::with_capacity(config.len());
        for entry in config {
            let (local, peer, key_file, role) = match entry {
                VirtualNetwork::Provider {
                    local_ip,
                    destination_ip,
                    key_file,
                    listen,
                } => (
                    *local_ip,
                    *destination_ip,
                    key_file,
                    Role::Provider(*listen),
                ),
                VirtualNetwork::Visitor {
                    local_ip,
                    destination_ip,
                    key_file,
                    path,
                } => {
                    let route = routes
                        .iter()
                        .find(|route| route.path == *path && route.kind == Kind::Stcp)
                        .context("虚拟网络缺少已授权的 STCP 访问入口")?;
                    let grant = grant.context("虚拟网络缺少控制会话授权")?;
                    (
                        *local_ip,
                        *destination_ip,
                        key_file,
                        Role::Visitor {
                            path: path.clone(),
                            endpoint: route.gateway_endpoint.clone(),
                            grant,
                        },
                    )
                }
            };
            let endpoints = Addresses::new(local, peer)?;
            ensure!(
                addresses.insert(local) && addresses.insert(peer),
                "本机虚拟网络地址冲突"
            );
            let key = read_key(key_file).await.context("读取虚拟网络密钥")?;
            entries.push((Network::new(endpoints, key), role));
        }
        Ok(Self(entries))
    }

    /// 全部接口预留成功才开始接入。失败时释放已创建的设备。
    pub fn bind(self) -> Result<Bound> {
        let mut bound = Bound {
            providers: Vec::new(),
            visitors: Vec::new(),
        };
        for (network, role) in self.0 {
            match role {
                Role::Provider(listen) => bound.providers.push(network.bind_provider(listen)?),
                Role::Visitor {
                    path,
                    endpoint,
                    grant,
                } => {
                    bound
                        .visitors
                        .push((network.bind_visitor(path, grant)?, endpoint));
                }
            }
        }
        Ok(bound)
    }
}

/// 持有已分配的 TUN 接口及其控制授权，丢弃时释放接口
pub struct Bound {
    providers: Vec<virtual_net::Provider>,
    visitors: Vec<(virtual_net::Visitor, String)>,
}

impl Bound {
    /// 将已绑定的接口和身份订阅交给扩展监督任务
    pub fn spawn(
        self,
        control: Config,
        identity: watch::Receiver<Arc<ActiveIdentity>>,
        jobs: &mut JoinSet<Result<()>>,
    ) {
        for provider in self.providers {
            jobs.spawn(provider.serve());
        }
        for (visitor, endpoint) in self.visitors {
            jobs.spawn(visitor.serve(
                Config {
                    endpoint,
                    ..control.clone()
                },
                identity.clone(),
            ));
        }
    }
}

async fn read_key(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(
        tokio::fs::metadata(path).await?.is_file(),
        "虚拟网络密钥需要普通文件"
    );
    let file = File::open(path).await?;
    ensure!(file.metadata().await?.is_file(), "虚拟网络密钥需要普通文件");
    let mut input = Zeroizing::new(String::new());
    file.take(67).read_to_string(&mut input).await?;
    let value = input.trim_end_matches(['\r', '\n']);
    ensure!(
        input.len() <= 66
            && value.len() == 64
            && value.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "虚拟网络密钥需要 64 个十六进制字符"
    );
    let mut decoded = Zeroizing::new([0; 32]);
    for (index, byte) in decoded.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)?;
    }
    ensure!(
        decoded.iter().any(|byte| *byte != 0),
        "虚拟网络密钥不能全为零"
    );
    Ok(decoded)
}
