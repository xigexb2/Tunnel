//! 提供中微子 Proxy 2.0.3 的控制会话与受管端口业务转发。
//!
//! 创建时间：2026-12-11T20:59:58+0800
//! 版本：0.0.1
//! 作者：xigexb

mod forward;
mod mappings;
mod session;

pub use self::mappings::{
    Mapping as NeutrinoMapping, NeutrinoMappings, Protocol as NeutrinoProtocol,
};

use self::session::{Command, Sessions};
use super::{
    InboundMessage, NeutrinoConnection, NeutrinoHandler, NeutrinoIdentity, NeutrinoReader,
    NeutrinoSessionFuture, NeutrinoWriter, ProxyMessage, TYPE_DISCONNECT, TYPE_HEARTBEAT,
    TYPE_UDP_DISCONNECT, UdpBaseInfo,
};
use crate::{NativeIngress, device_stream};
use anyhow::{Context, Result, bail};
use std::sync::Arc;
use tokio::{
    sync::{Semaphore, mpsc},
    time::{Duration, timeout},
};
use tunnel_session::State;
use uuid::Uuid;

/// 同时持有的访问者会话总数，包含尚未配对的请求。
const MAX_VISITORS: usize = 512;
/// 等待控制连接收到下一条消息的空闲时限。
const CONTROL_IDLE: Duration = Duration::from_secs(120);

/// 共享在明文与 TLS 入口之间，统一管理身份代次及业务资源。
pub struct NeutrinoBusiness {
    state: Arc<State>,
    ingress: Arc<NativeIngress>,
    mappings: NeutrinoMappings,
    sessions: Sessions,
    visitors: Semaphore,
}

impl NeutrinoBusiness {
    /// 为本代网关构建业务运行时，管理端和兼容入口共享原生端口池。
    pub fn new(state: Arc<State>, ingress: Arc<NativeIngress>, mappings: NeutrinoMappings) -> Self {
        Self {
            state,
            ingress,
            mappings,
            sessions: Sessions::default(),
            visitors: Semaphore::new(MAX_VISITORS),
        }
    }

    /// 复验提供端权限、登记控制代次并持有该代次的监听与业务。
    async fn control(
        &self,
        mut connection: NeutrinoConnection,
        identity: NeutrinoIdentity,
    ) -> Result<()> {
        // 先登记吊销信号，再复验 AUTH 完成前后的管理状态。
        let mut legacy_removals = self.ingress.neutrino_legacy_removals.subscribe();
        let authorized = async {
            let device = device_stream::register_use(&self.state, &identity.provider_id).await?;
            if identity.managed {
                let binding = self
                    .state
                    .db
                    .compat_client_for_key(
                        &identity.license_key,
                        tunnel_storage::ClientType::Neutrino,
                    )
                    .await?;
                anyhow::ensure!(
                    binding.as_ref().is_some_and(
                        |(id, owner)| id == &identity.provider_id && owner == &identity.owner
                    ),
                    "中微子实例已停用或密钥已轮换"
                );
            } else {
                anyhow::ensure!(
                    !legacy_removals.borrow().contains(&identity.provider_id),
                    "中微子旧凭据已解除"
                );
                let owner = self.state.db.device_owner(&identity.provider_id).await?;
                anyhow::ensure!(
                    owner.as_deref() == Some(identity.owner.as_str()),
                    "中微子提供端归属已变更"
                );
            }
            Ok(device)
        }
        .await;
        let device = match authorized {
            Ok(device) => device,
            Err(error) => {
                let response = ProxyMessage::auth_result(1, "auth failed", "")?;
                connection.writer.write_message(&response).await?;
                return Err(error);
            }
        };
        let success = ProxyMessage::auth_result(0, "auth success!", &identity.license_key)?;
        let Some((registration, messages)) =
            self.sessions.register(identity, connection.peer, device)
        else {
            connection
                .writer
                .write_message(&ProxyMessage::auth_result(
                    1,
                    "this provider already has another client",
                    "",
                )?)
                .await?;
            bail!("中微子提供端已有其他控制连接");
        };
        let command = &registration.command;
        let mut stopped = command.stopped.clone();
        tokio::select! {
            biased;
            _ = command.device.cancelled() => Ok(()),
            _ = legacy_removals.wait_for(|removed| removed.contains(&command.identity.provider_id)),
                if !command.identity.managed => Ok(()),
            _ = stopped.changed() => Ok(()),
            result = async {
                // 确认原控制代次释放套接字后再激活新代次。
                let _exclusive = command.gate.lock().await;
                connection.writer.write_message(&success).await?;
                let _online = self.state.compat_online.register(&command.identity.provider_id);
                tokio::select! {
                    result = self.read_control(connection.reader, command) => result,
                    result = Self::write_control(connection.writer, messages, command) => result,
                    () = self.run_mappings(command) => Ok(()),
                }
            } => result,
        }
    }

    /// 接收心跳及客户端未能打开目标时的取消消息。
    async fn read_control(&self, mut reader: NeutrinoReader, command: &Arc<Command>) -> Result<()> {
        loop {
            let message = timeout(CONTROL_IDLE, reader.read_session_message())
                .await
                .context("中微子控制连接空闲超时")??;
            match message.message_type {
                TYPE_HEARTBEAT => {
                    command.heartbeat.notify_one();
                }
                TYPE_DISCONNECT | TYPE_UDP_DISCONNECT => {
                    let visitor = Uuid::parse_str(&message.info).ok().or_else(|| {
                        // 原版客户端建立 UDP 工作通道失败时以 TCP DISCONNECT 包裹 UDP 信息。
                        serde_json::from_str::<UdpBaseInfo>(&message.info)
                            .ok()
                            .and_then(|info| Uuid::parse_str(&info.visitor_id).ok())
                    });
                    if let Some(visitor) = visitor {
                        self.sessions.reject(command, visitor);
                    }
                }
                _ => bail!("中微子控制连接收到不支持的消息"),
            }
        }
    }

    /// 以接收顺序写入控制消息，写失败后放弃该连接。
    async fn write_control(
        mut writer: NeutrinoWriter,
        mut messages: mpsc::Receiver<ProxyMessage>,
        command: &Command,
    ) -> Result<()> {
        loop {
            tokio::select! {
                _ = command.heartbeat.notified() => writer.write_message(&ProxyMessage::heartbeat()).await?,
                message = messages.recv() => {
                    let Some(message) = message else { return Ok(()); };
                    writer.write_message(&message).await?;
                }
            }
        }
    }
}

impl NeutrinoHandler for NeutrinoBusiness {
    /// 执行已认证的控制会话。
    fn serve_control(
        &self,
        connection: NeutrinoConnection,
        identity: NeutrinoIdentity,
    ) -> NeutrinoSessionFuture<'_> {
        Box::pin(self.control(connection, identity))
    }

    /// 消费工作首帧凭据，并把连接移交给对应的访问者任务。
    fn serve_work(
        &self,
        mut connection: NeutrinoConnection,
        first: InboundMessage,
    ) -> NeutrinoSessionFuture<'_> {
        Box::pin(async move {
            let authorized = self.sessions.attach(&first, connection.peer);
            drop(first);
            match authorized {
                Ok(visitor) => visitor
                    .send(connection)
                    .map_err(|_| anyhow::anyhow!("中微子访问者已结束")),
                Err(error) => {
                    let rejection =
                        ProxyMessage::error(2, "connect failed", "work connection rejected")?;
                    connection.writer.write_message(&rejection).await?;
                    Err(error)
                }
            }
        })
    }
}
