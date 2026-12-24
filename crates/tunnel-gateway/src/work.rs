//! 工作票据生命周期及其与控制会话的绑定关系

use super::relay::Mode;
use anyhow::{Context, Result, bail, ensure};
use std::{net::SocketAddr, time::Duration};
use tokio::{sync::oneshot, time::timeout};
use tunnel_protocol::{
    Kind, Response,
    relay_protocol::{RelayWork, RelayWorkMode},
    snapshot::WorkRevision,
};
use tunnel_session::notification_metrics::WorkOutcome;
use tunnel_session::{Bound, Pending, State};
use tunnel_storage::Mapping;
use tunnel_transport as wire;
use uuid::Uuid;

mod binding;
mod stream;
pub(super) use binding::{WorkOrigin, bind};
pub(crate) use stream::RelayStream;

// TLS 建连和 WebSocket 升级各有独立期限，额外预留回执传输时间。
const TARGET_READY_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug)]
pub(super) struct UdpSessionRequired;

impl std::fmt::Display for UdpSessionRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UDP 转发要求双方支持 UDP 会话")
    }
}

impl std::error::Error for UdpSessionRequired {}

pub(super) async fn request_work_with_proxy(
    state: &State,
    mapping: &Mapping,
    kind: Kind,
    addresses: Option<(SocketAddr, SocketAddr)>,
) -> Result<(Bound, Mode)> {
    let opened = open_work(state, mapping, kind, addresses).await;
    let (bound, mode) = match opened {
        Ok(work) => work,
        Err(error) => {
            state.notification_metrics.record(WorkOutcome::RelayFailed);
            return Err(error);
        }
    };
    let confirmed = confirm_target(bound, mode).await;
    let outcome = if confirmed.is_ok() {
        WorkOutcome::Ready
    } else {
        WorkOutcome::TargetFailed
    };
    state.notification_metrics.record(outcome);
    confirmed
}

pub(super) async fn probe_work(
    state: &State,
    mapping: &Mapping,
    addresses: Option<(SocketAddr, SocketAddr)>,
) -> Result<(Bound, Mode)> {
    let (bound, mode) = open_work(state, mapping, Kind::Tcp, addresses).await?;
    confirm_target(bound, mode).await
}

/// 探测使用独立 UDP 工作流和真实提供端，不计入业务转发的成功或失败数。
pub(super) async fn probe_datagrams(
    state: &State,
    mapping: &Mapping,
    addresses: Option<(SocketAddr, SocketAddr)>,
) -> Result<Bound> {
    let (bound, mode) = open_work(state, mapping, Kind::Udp, addresses).await?;
    Ok(confirm_target(bound, mode).await?.0)
}

async fn confirm_target(mut bound: Bound, mode: Mode) -> Result<(Bound, Mode)> {
    let wait = super::relay::lifetime(bound.expires).min(TARGET_READY_TIMEOUT);
    ensure!(!wait.is_zero(), "工作连接的设备认证已过期");
    let response: Response = tokio::select! {
        biased;
        _ = bound.device_use.cancelled() => bail!("工作连接的设备认证已撤销"),
        result = timeout(wait, wire::control_value(&mut bound.socket)) => {
            result.context("等待业务目标连接确认超时")??
                .context("提供端在确认业务目标前关闭工作连接")?
        }
    };
    ensure!(matches!(response, Response::Ready), "目标连接失败");
    Ok((bound, mode))
}

/// 领取与控制会话绑定的工作连接，目标的确认由调用方读取。
pub(super) async fn open_work(
    state: &State,
    mapping: &Mapping,
    kind: Kind,
    addresses: Option<(SocketAddr, SocketAddr)>,
) -> Result<(Bound, Mode)> {
    let ticket = Uuid::new_v4();
    let _cleanup = WorkTicket { state, ticket };
    let (ready, wait) = oneshot::channel();
    let target_settings = mapping.target_settings();
    let adapter = target_settings.target_adapter.as_ref();
    let custom_headers = adapter.is_some_and(|adapter| !adapter.request_headers.is_empty());
    let source = adapter
        .filter(|adapter| adapter.uses_source())
        .map(|_| {
            addresses
                .map(|(source, _)| source)
                .context("缺少实际业务接入地址")
        })
        .transpose()?;
    let target = mapping.target.parse::<SocketAddr>();
    let target_authority = target.is_err().then(|| mapping.target.clone());
    // 新格式携带完整域名，由提供端解析。旧字段使用不可连接的保留端口作占位。
    let target = target.unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)));
    let target_extensions = target_authority.is_some() || !target_settings.is_empty();
    let confirmed = crate::control::mapping_assignments::ready(state, mapping).await?;
    let (mode, latency, observation);
    {
        let controls = state.controls.lock().await;
        let provider = controls
            .get(&mapping.provider)
            .filter(|control| crate::control::mapping_assignments::current(control, confirmed))
            .context("设备未上线或未启用后台托管")?;
        ensure!(
            !custom_headers || provider.target_headers,
            "提供端客户端尚不支持自定义目标请求头"
        );
        mode = match kind {
            Kind::Tcp => Mode::Tcp,
            Kind::Udp if provider.udp_session => Mode::UdpSession,
            Kind::Udp => return Err(UdpSessionRequired.into()),
        };
        let preferred_protocol = provider
            .relay_protocols
            .map(|supported| supported.default_protocol());
        let protocol = if let Some(protocol) = mapping.relay_protocol {
            ensure!(
                provider
                    .relay_protocols
                    .is_some_and(|supported| supported.contains(protocol)),
                "提供端未声明映射指定的工作中继协议"
            );
            Some(protocol)
        } else {
            provider
                .relay_protocols
                .map(|supported| {
                    supported
                        .iter()
                        .find(|&protocol| state.relay_protocols.contains(protocol))
                        .context("网关与提供端没有共同启用的工作中继协议")
                })
                .transpose()?
        };
        ensure!(
            protocol.is_none_or(|protocol| state.relay_protocols.contains(protocol)),
            "网关未启用所需的工作中继协议"
        );
        ensure!(
            mapping.relay_compression.is_none() || provider.relay_compression.is_some(),
            "提供端未声明逐映射工作中继压缩能力"
        );
        let relay_compression = mapping.relay_compression.or(provider.relay_compression);
        let revision = mapping
            .applied_revision
            .filter(|_| provider.work_revision)
            .map(|revision| WorkRevision {
                revision,
                generation: provider.generation,
            });
        let command = if let Some(version) = mapping.proxy_protocol {
            let (source, destination) = addresses.context("缺少业务接入地址")?;
            match kind {
                Kind::Tcp
                    if provider.proxy_protocol
                        && (version == tunnel_protocol::proxy_protocol::Version::V2
                            || provider.proxy_protocol_v1) =>
                {
                    Response::OpenProxyTcp {
                        ticket,
                        target,
                        version,
                        source,
                        destination,
                    }
                }
                Kind::Udp
                    if provider.proxy_udp
                        && mode == Mode::UdpSession
                        && version == tunnel_protocol::proxy_protocol::Version::V2 =>
                {
                    Response::OpenProxyUdp {
                        ticket,
                        target,
                        source,
                        destination,
                    }
                }
                _ => bail!("提供端不支持此业务的 PROXY 协议"),
            }
        } else if mode == Mode::UdpSession {
            Response::OpenDatagrams { ticket, target }
        } else {
            Response::Open {
                ticket,
                target,
                kind,
            }
        };
        let command = if target_extensions
            || revision.is_some()
            || mapping.relay_protocol.is_some()
            || protocol != preferred_protocol
            || mapping.relay_compression.is_some()
        {
            let work = RelayWork {
                ticket,
                target,
                target_authority,
                target_settings: (!target_settings.is_empty()).then_some(target_settings),
                source,
                compression: mapping.relay_compression,
                mode: match command {
                    Response::OpenProxyTcp {
                        version,
                        source,
                        destination,
                        ..
                    } => RelayWorkMode::ProxyTcp {
                        version,
                        source,
                        destination,
                    },
                    Response::OpenProxyUdp {
                        source,
                        destination,
                        ..
                    } => RelayWorkMode::ProxyUdp {
                        source,
                        destination,
                    },
                    Response::OpenDatagrams { .. } => RelayWorkMode::Datagrams,
                    _ => RelayWorkMode::Tcp,
                },
            };
            match revision {
                Some(revision) => Response::OpenVersioned {
                    protocol: mapping.relay_protocol.or(protocol),
                    work,
                    revision,
                },
                None => Response::OpenRelay {
                    protocol: protocol.context("提供端未声明默认工作中继协议")?,
                    work,
                },
            }
        } else {
            command
        };
        state.pending().insert(
            ticket,
            Pending {
                device: mapping.provider.clone(),
                path: mapping.path.clone(),
                control_generation: provider.generation,
                relay_protocol: protocol,
                relay_compression,
                revision,
                ready,
            },
        );
        if provider.commands.try_send(command).is_err() {
            state.work_metrics.queue_rejected();
            bail!("控制连接当前不可用");
        }
        latency = provider.work_latency.clone();
        observation = state.work_metrics.wait();
    }
    match timeout(state.relay_ticket_timeout, wait).await {
        Ok(Ok(bound)) => {
            observation.bound(&latency);
            Ok((bound, mode))
        }
        Ok(Err(error)) => {
            observation.closed();
            Err(error.into())
        }
        Err(error) => {
            observation.timed_out();
            Err(error.into())
        }
    }
}

struct WorkTicket<'a> {
    state: &'a State,
    ticket: Uuid,
}

impl Drop for WorkTicket<'_> {
    fn drop(&mut self) {
        // 停用映射或访问端取消工作请求时立即清除未消费票据。
        self.state.pending().remove(&self.ticket);
    }
}
