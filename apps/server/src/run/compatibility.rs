//! 将管理台保存的兼容客户端设置接入网关运行代次。

use super::{frp, frp_ingress::FrpIngress, ingress, neutrino};
use anyhow::{Result, ensure};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio_util::sync::CancellationToken;
use tunnel_gateway::{CompatPortPolicy, NativeIngress};
use tunnel_management::compat_clients::{CompatClients, FrpSettings, NeutrinoSettings};
use tunnel_session::State;

type Endpoints = Vec<(&'static str, Option<SocketAddr>)>;

#[derive(Clone)]
pub(super) struct Ports {
    tcp: Endpoints,
    udp: Endpoints,
    native_bind: IpAddr,
    kcp_relay: SocketAddr,
    reserved: Vec<u16>,
}

pub(super) struct Prepared {
    frp: frp::FrpArgs,
    neutrino: neutrino::NeutrinoArgs,
    pub(super) reserved: Vec<u16>,
}

impl Ports {
    pub(super) fn new(
        tcp: Endpoints,
        udp: Endpoints,
        native_bind: IpAddr,
        kcp_relay: SocketAddr,
    ) -> Result<Self> {
        let reserved = ingress::reserved_ports(&tcp, &udp)?;
        Ok(Self {
            tcp,
            udp,
            native_bind,
            kcp_relay,
            reserved,
        })
    }

    pub(super) fn core_reserved(&self) -> &[u16] {
        &self.reserved
    }

    /// 加载托管证书并检查已有映射，避免启动监听时覆盖已分配的业务端口。
    pub(super) async fn prepare_active(
        &self,
        clients: &CompatClients,
        mut frp: FrpSettings,
        neutrino: &NeutrinoSettings,
    ) -> Result<Prepared> {
        if frp.enabled {
            frp.managed_ca_pem = Some(clients.frp_managed_ca().await?);
        }
        let prepared = self.prepare(&frp, neutrino)?;
        ensure!(
            clients
                .check_reserved_ports(&self.compatibility_reserved(&prepared))
                .await?,
            "兼容客户端入口端口已被原生映射或 Web 入口占用"
        );
        Ok(prepared)
    }

    pub(super) fn compatibility_reserved(&self, prepared: &Prepared) -> Vec<u16> {
        prepared
            .reserved
            .iter()
            .copied()
            .filter(|port| self.reserved.binary_search(port).is_err())
            .collect()
    }

    pub(super) fn prepare(
        &self,
        frp_settings: &FrpSettings,
        neutrino_settings: &NeutrinoSettings,
    ) -> Result<Prepared> {
        let mut frp = frp::FrpArgs::try_from(frp_settings)?;
        frp.use_shared_kcp(self.kcp_relay);
        let neutrino = neutrino::NeutrinoArgs::try_from(neutrino_settings)?;
        let mut tcp = self.tcp.clone();
        let mut udp = self.udp.clone();
        tcp.extend(frp.reserved_tcp_endpoints());
        tcp.extend(neutrino.reserved_endpoints());
        udp.extend(frp.reserved_udp_endpoints());
        let reserved = ingress::reserved_ports(&tcp, &udp)?;
        if frp_settings.enabled {
            for address in [frp_settings.http, frp_settings.https, frp_settings.tcpmux]
                .into_iter()
                .flatten()
            {
                ensure!(
                    address.ip() == self.native_bind,
                    "FRP 业务监听 IP 必须与网关业务监听 IP 一致"
                );
                ensure!(
                    (frp_settings.legacy_tcp_listener && address == frp_settings.control)
                        || !reserved.contains(&address.port()),
                    "FRP 业务端口 {} 已被网关入口预留",
                    address.port()
                );
            }
        }
        Ok(Prepared {
            frp,
            neutrino,
            reserved,
        })
    }
}

pub(super) struct Listeners {
    pub(super) frp: Option<frp::FrpListener>,
    pub(super) neutrino: Option<neutrino::NeutrinoListener>,
}

pub(super) async fn bind(
    prepared: Result<Prepared>,
    settings: &CompatClients,
    frp_revision: u64,
    neutrino_revision: u64,
    state: &Arc<State>,
    native: &Arc<NativeIngress>,
) -> Listeners {
    let Ok(Prepared { frp, neutrino, .. }) = prepared else {
        let error = Some("兼容客户端设置与当前网关入口冲突，请修改配置");
        settings.set_runtime(frp_revision, false, error, neutrino_revision, false, error);
        return Listeners {
            frp: None,
            neutrino: None,
        };
    };
    let frp_enabled = frp.frp_enabled;
    let neutrino_enabled = neutrino.enabled();
    let frp_ingress = frp_enabled.then(|| {
        Arc::new(FrpIngress::new(
            state.clone(),
            native.clone(),
            frp.frp_control,
            CompatPortPolicy::new(
                frp.frp_allow_port_groups.iter().cloned().collect(),
                frp.frp_allow_ports.clone(),
            ),
        ))
    });
    let (frp, neutrino) = tokio::join!(
        frp::FrpListener::bind(frp, frp_ingress, settings.clone()),
        neutrino::NeutrinoListener::bind(neutrino, state.db.clone()),
    );
    let (frp, frp_error) = listener_result(frp, "启动 FRP 入口失败，请检查端口占用和监听地址");
    let (neutrino, neutrino_error) =
        listener_result(neutrino, "启动中微子入口失败，请检查端口占用和监听地址");
    settings.set_runtime(
        frp_revision,
        frp_enabled && frp.is_some(),
        frp_error,
        neutrino_revision,
        neutrino_enabled && neutrino.is_some(),
        neutrino_error,
    );
    Listeners { frp, neutrino }
}

/// 单个兼容入口启动失败时保留管理台，以便管理员调整配置。
fn listener_result<T>(
    result: Result<T>,
    message: &'static str,
) -> (Option<T>, Option<&'static str>) {
    match result {
        Ok(listener) => (Some(listener), None),
        Err(error) => {
            tracing::warn!(%error, "{message}");
            (None, Some(message))
        }
    }
}

pub(super) async fn run_frp(
    listener: Option<frp::FrpListener>,
    state: Arc<State>,
    shutdown: CancellationToken,
) -> Result<()> {
    match listener {
        Some(listener) => listener.run(state, shutdown).await,
        None => {
            shutdown.cancelled().await;
            Ok(())
        }
    }
}

pub(super) async fn run_neutrino(
    listener: Option<neutrino::NeutrinoListener>,
    state: Arc<State>,
    native: Arc<NativeIngress>,
    shutdown: CancellationToken,
) -> Result<()> {
    if let Some(listener) = listener {
        listener.run(state, native, shutdown).await
    } else {
        shutdown.cancelled().await;
        Ok(())
    }
}
