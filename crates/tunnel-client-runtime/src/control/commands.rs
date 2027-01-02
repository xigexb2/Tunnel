//! 仅在提供端接收工作票据，直连和中继共享业务并发预算。

use crate::{
    DeviceLogCapture, audit, mqtt, p2p,
    relay_pool::RelayPools,
    service::console::Traffic,
    work::{Endpoint, ProxyTcp, RelayWork, WorkTarget, work},
};
use anyhow::{Context as _, Result, bail};
use std::sync::Arc;
use tokio::{sync::Semaphore, task::JoinSet};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::{Kind, Response, device_logs::Event};

pub(super) struct Context<'a> {
    pub(super) actor: &'static str,
    pub(super) config: &'a Config,
    pub(super) id: &'a Arc<ActiveIdentity>,
    pub(super) slots: &'a Arc<Semaphore>,
    pub(super) jobs: &'a mut JoinSet<()>,
    pub(super) relay_pool: Option<&'a RelayPools>,
    pub(super) bridge_handle: Option<&'a tunnel_transport::BridgeHandle>,
    pub(super) p2p_enabled: bool,
    pub(super) traffic: &'a mut Traffic,
    pub(super) logs: &'a DeviceLogCapture,
}

pub(super) fn dispatch(response: Response, context: Context<'_>) -> Result<()> {
    let Context {
        actor,
        config,
        id,
        slots,
        jobs,
        relay_pool,
        bridge_handle,
        p2p_enabled,
        traffic,
        logs,
    } = context;
    if actor == "endpoint" {
        bail!("Endpoint 不接受提供端工作命令");
    }
    let mut revision = None;
    let mut target_authority = None;
    let mut target_settings = None;
    let mut source = None;
    let (ticket, target, action, (protocol, compression)) = match response {
        Response::Open {
            ticket,
            target,
            kind: Kind::Tcp,
        } => (ticket, target, RelayWork::Tcp(None), (None, None)),
        Response::OpenProxyTcp {
            ticket,
            target,
            version,
            source,
            destination,
        } => (
            ticket,
            target,
            RelayWork::Tcp(Some(ProxyTcp {
                version,
                source,
                destination,
            })),
            (None, None),
        ),
        Response::OpenDatagrams { ticket, target } => {
            (ticket, target, RelayWork::Udp { proxy: None }, (None, None))
        }
        Response::OpenProxyUdp {
            ticket,
            target,
            source,
            destination,
        } => (
            ticket,
            target,
            RelayWork::Udp {
                proxy: Some((source, destination)),
            },
            (None, None),
        ),
        Response::OpenRelay { protocol, work } => {
            target_authority = work.target_authority;
            target_settings = work.target_settings;
            source = work.source;
            (
                work.ticket,
                work.target,
                work.mode.into(),
                (Some(protocol), work.compression),
            )
        }
        Response::OpenVersioned {
            protocol,
            work,
            revision: issued,
        } => {
            if issued.revision < 0 || issued.generation.is_nil() {
                bail!("工作票据配置版本无效");
            }
            revision = Some(issued);
            target_authority = work.target_authority;
            target_settings = work.target_settings;
            source = work.source;
            (
                work.ticket,
                work.target,
                work.mode.into(),
                (protocol, work.compression),
            )
        }
        Response::OpenP2p { access_id, target } | Response::OpenP2pUdp { access_id, target } => {
            let datagram = matches!(response, Response::OpenP2pUdp { .. });
            if p2p_enabled
                && !access_id.is_nil()
                && tunnel_protocol::validate_target(target).is_ok()
                && let Ok(permit) = slots.clone().try_acquire_owned()
            {
                let (config, id) = (config.clone(), id.clone());
                jobs.spawn(async move {
                    let _permit = permit;
                    if let Err(error) =
                        p2p::provide(&config, &id, access_id, target, datagram).await
                    {
                        audit::failure(
                            actor,
                            &target.to_string(),
                            if datagram {
                                "p2p.provide.udp"
                            } else {
                                "p2p.provide"
                            },
                            "failure",
                            &format!("access_id={access_id} error={error:#}"),
                        );
                    }
                });
            }
            return Ok(());
        }
        _ => bail!("控制响应无效"),
    };
    let Ok(endpoint) = Endpoint::new(target, target_authority) else {
        audit::failure(
            actor,
            &config.endpoint,
            "work.target.validate",
            "rejected",
            "reason=invalid_target",
        );
        return Ok(());
    };
    let Ok(permit) = slots.clone().try_acquire_owned() else {
        traffic.busy();
        return Ok(());
    };
    let relay = relay_pool.and_then(|pool| pool.access(protocol, compression));
    let bridge = bridge_handle.cloned();
    if relay.is_none() && bridge.is_none() {
        logs.record(Event::WorkRelayFailed);
        audit::failure(
            actor,
            &config.endpoint,
            "work.relay.select",
            "failure",
            &format!("protocol={protocol:?} compression={compression:?} reason=unavailable"),
        );
        return Ok(());
    }
    traffic.dispatched();
    let logs = logs.clone();
    let trust = id.trust.clone();
    jobs.spawn(async move {
        let _permit = permit;
        let binding = tunnel_protocol::snapshot::WorkBinding { ticket, revision };
        let location = endpoint.authority().to_owned();
        let target = WorkTarget {
            endpoint,
            settings: target_settings,
            trust,
            source,
        };
        let connect = async {
            if let Some(bridge) = bridge {
                mqtt::work(&bridge, protocol, compression).await
            } else {
                relay.context("没有可用的直连工作中继")?.take().await
            }
        };
        if let Err(error) = work(connect, binding, target, action, &logs).await {
            audit::failure(
                actor,
                &location,
                "work.connect",
                "failure",
                &format!("error={error:#}"),
            );
        }
    });
    Ok(())
}
