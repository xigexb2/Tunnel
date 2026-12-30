//! 管理中微子控制代次和一次性访问者凭据。
//!
//! 创建时间：2026-12-11T20:59:58+0800
//! 版本：0.0.1
//! 作者：xigexb

use crate::neutrino::{
    NeutrinoConnection, NeutrinoIdentity, ProxyMessage, TYPE_CONNECT, TYPE_UDP_CONNECT, UdpBaseInfo,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError},
};
use tokio::{
    sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot, watch},
    time::{Duration, timeout},
};
use tunnel_session::DeviceUse;
use uuid::Uuid;

/// 等待客户端建立工作通道的上限。
const ATTACH_TIMEOUT: Duration = Duration::from_secs(20);
/// 每条控制连接最多排队的建连消息数。
const CONTROL_QUEUE: usize = 64;

/// 连接注册表。同步临界区只执行有界索引操作。
#[derive(Default)]
pub(super) struct Sessions {
    connected: Mutex<HashMap<String, Connected>>,
    pending: Mutex<HashMap<Uuid, Pending>>,
}

/// 当前提供端的控制注册记录。
#[derive(Default)]
struct Connected {
    gate: Arc<AsyncMutex<()>>,
    users: usize,
    current: Option<Current>,
}

struct Current {
    command: Arc<Command>,
    _stop: watch::Sender<()>,
}

/// 已认证的控制代次。访问者只持有业务所需的发送端与身份。
pub(super) struct Command {
    pub(super) identity: NeutrinoIdentity,
    pub(super) device: DeviceUse,
    pub(super) gate: Arc<AsyncMutex<()>>,
    pub(super) outgoing: mpsc::Sender<ProxyMessage>,
    pub(super) heartbeat: Notify,
    pub(super) stopped: watch::Receiver<()>,
    peer: SocketAddr,
}

/// 控制连接退出时，只移除本代记录。
pub(super) struct Registration<'a> {
    registry: &'a Sessions,
    pub(super) command: Arc<Command>,
}

/// 等待接入的工作连接及其唯一归属。
struct Pending {
    command: Arc<Command>,
    udp: Option<UdpTarget>,
    link: oneshot::Sender<NeutrinoConnection>,
}

/// UDP 接入帧应回显的服务器映射信息。
struct UdpTarget {
    server_port: i32,
    target_ip: String,
    target_port: i32,
}

/// 工作通道等待结束时自动撤销凭据。
struct PendingRegistration<'a> {
    sessions: &'a Sessions,
    visitor: Uuid,
}

impl Sessions {
    /// 登记控制连接和有界发送队列，同一身份重连取代旧代。
    pub(super) fn register(
        &self,
        identity: NeutrinoIdentity,
        peer: SocketAddr,
        device: DeviceUse,
    ) -> Option<(Registration<'_>, mpsc::Receiver<ProxyMessage>)> {
        let mut connected = self
            .connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if device.is_revoked() {
            return None;
        }
        let slot = connected.entry(identity.provider_id.clone()).or_default();
        if let Some(previous) = &slot.current
            && !previous.command.device.is_revoked()
        {
            let current = &previous.command.identity;
            if current.license_key != identity.license_key
                || current.client_id != identity.client_id
            {
                return None;
            }
        }
        let (stop, stopped) = watch::channel(());
        let (outgoing, messages) = mpsc::channel(CONTROL_QUEUE);
        let command = Arc::new(Command {
            identity,
            device,
            gate: slot.gate.clone(),
            outgoing,
            heartbeat: Notify::new(),
            stopped,
            peer,
        });
        // 替换时关闭原代通知，各代都释放后再回收共用的交接锁。
        slot.users += 1;
        slot.current = Some(Current {
            command: command.clone(),
            _stop: stop,
        });
        Some((
            Registration {
                registry: self,
                command,
            },
            messages,
        ))
    }

    /// 注册一次性访问者凭据并通知已认证客户端开始建连。
    ///
    /// # Cancel safety
    ///
    /// 发送过的请求可能继续抵达客户端。撤销凭据后，迟到的工作连接会被拒绝。
    pub(super) async fn request(
        &self,
        command: &Arc<Command>,
        visitor: Uuid,
        message: ProxyMessage,
        udp: Option<&UdpBaseInfo>,
    ) -> Result<NeutrinoConnection> {
        let (link, connection) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            ensure!(!command.device.is_revoked(), "中微子客户端已被撤销");
            ensure!(!pending.contains_key(&visitor), "中微子访问者标识已存在");
            pending.insert(
                visitor,
                Pending {
                    command: command.clone(),
                    udp: udp.map(|info| UdpTarget {
                        server_port: info.server_port,
                        target_ip: info.target_ip.clone(),
                        target_port: info.target_port,
                    }),
                    link,
                },
            );
        }
        let _registration = PendingRegistration {
            sessions: self,
            visitor,
        };
        command
            .outgoing
            .try_send(message)
            .context("中微子控制连接队列不可用")?;
        timeout(ATTACH_TIMEOUT, connection)
            .await
            .context("中微子工作连接等待超时")?
            .context("中微子访问者建连取消")
    }

    /// 仅由所属控制通道处理客户端报告的用户目标连接失败。
    pub(super) fn reject(&self, command: &Arc<Command>, visitor: Uuid) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if pending
            .get(&visitor)
            .is_some_and(|entry| Arc::ptr_eq(&entry.command, command))
        {
            pending.remove(&visitor);
        }
    }

    /// 校验工作首帧，成功时原子地认领一次性访问者凭据。
    pub(super) fn attach(
        &self,
        first: &ProxyMessage,
        peer: SocketAddr,
    ) -> Result<oneshot::Sender<NeutrinoConnection>> {
        let udp;
        let (visitor, license, status) = match first.message_type {
            TYPE_CONNECT => {
                ensure!(first.data.is_empty(), "中微子 TCP CONNECT 数据无效");
                let (visitor, license) = first
                    .info
                    .split_once('@')
                    .context("中微子 TCP CONNECT 格式无效")?;
                (visitor, license, None)
            }
            TYPE_UDP_CONNECT => {
                udp = serde_json::from_str::<UdpBaseInfo>(&first.info)
                    .context("中微子 UDP CONNECT 格式无效")?;
                (
                    udp.visitor_id.as_str(),
                    std::str::from_utf8(&first.data)?,
                    Some(&udp),
                )
            }
            _ => bail!("中微子工作通道首帧无效"),
        };
        let visitor = Uuid::parse_str(visitor).context("中微子访问者标识无效")?;
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = pending.get(&visitor).context("中微子访问者已失效")?;
        ensure!(
            entry.command.identity.license_key == license
                && entry.command.peer.ip().to_canonical() == peer.ip().to_canonical()
                && !entry.command.device.is_revoked()
                && matches!(entry.command.stopped.has_changed(), Ok(false)),
            "中微子工作连接与当前控制连接不匹配"
        );
        match (&entry.udp, status) {
            (None, None) => {}
            (Some(expected), Some(actual))
                if expected.server_port == actual.server_port
                    && expected.target_ip == actual.target_ip
                    && expected.target_port == actual.target_port => {}
            _ => bail!("中微子工作连接与请求的映射不匹配"),
        }
        pending
            .remove(&visitor)
            .map(|entry| entry.link)
            .context("中微子访问者已失效")
    }
}

impl Drop for Registration<'_> {
    /// 从注册表回收本代控制连接。
    fn drop(&mut self) {
        let mut connected = self
            .registry
            .connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let provider = &self.command.identity.provider_id;
        if let Some(slot) = connected.get_mut(provider) {
            if slot
                .current
                .as_ref()
                .is_some_and(|entry| Arc::ptr_eq(&entry.command, &self.command))
            {
                slot.current = None;
            }
            slot.users -= 1;
            if slot.users == 0 {
                connected.remove(provider);
            }
        }
    }
}

impl Drop for PendingRegistration<'_> {
    /// 回收超时、失败或取消的访问者凭据。
    fn drop(&mut self) {
        self.sessions
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.visitor);
    }
}
