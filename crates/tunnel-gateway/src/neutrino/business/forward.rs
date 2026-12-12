//! 在受管端口接入访问者，并按中微子帧转发 TCP 和 UDP 载荷。
//!
//! 创建时间：2026-12-11T20:59:58+0800
//! 版本：0.0.1
//! 作者：xigexb

use super::{
    Command, NeutrinoBusiness, NeutrinoConnection, ProxyMessage, TYPE_DISCONNECT, TYPE_HEARTBEAT,
    TYPE_UDP_DISCONNECT, UdpBaseInfo,
    mappings::{Mapping, Protocol},
};
use crate::{
    CompatPort,
    native::{HEADER_BUDGET, MAX_CREDIT, RESPONSE_MULTIPLIER},
    neutrino::{TYPE_CONNECT, TYPE_TRANSFER, TYPE_UDP_CONNECT, TYPE_UDP_TRANSFER},
};
use anyhow::{Context, Result, bail, ensure};
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Notify,
    time::{sleep, timeout},
};
use tunnel_protocol::frame::MAX_UDP;
use uuid::Uuid;

/// 相同映射在授权暂不可用时再次尝试的间隔。
const RETRY_INTERVAL: Duration = Duration::from_secs(5);
/// 连续无法绑定时，限制端口池重试频率。
const MAX_RETRY_INTERVAL: Duration = Duration::from_secs(60);
/// 工作连接从客户端接收下一帧的最长空闲时间。
const WORK_IDLE: Duration = Duration::from_secs(120);
/// 已读出的 TCP 数据写向访问端的时限。
const VISITOR_WRITE_TIMEOUT: Duration = Duration::from_secs(20);
/// 每次 TCP 读写的载荷上限。
const TCP_CHUNK_SIZE: usize = 16 * 1024;
/// 每个业务端口同时处理的访问者数量。
const PER_PORT_VISITORS: usize = 128;

impl NeutrinoBusiness {
    /// 控制通道存活期间持有已授权的映射，控制通道关闭时同步释放。
    pub(super) async fn run_mappings(&self, command: &Arc<Command>) {
        let mut updates = self.ingress.neutrino_mappings.subscribe();
        let provider = &command.identity.provider_id;
        let mut active = HashMap::new();
        loop {
            let snapshot = updates.borrow_and_update().clone();
            let mappings = snapshot
                .as_deref()
                .unwrap_or(&self.mappings)
                .for_provider(provider);
            let desired: HashSet<_> = mappings.iter().collect();
            // 仅回收配置已删除或已修改的映射，其余任务继续持有监听和访问连接。
            active.retain(|mapping, _| desired.contains(mapping));
            for mapping in mappings {
                active.entry(mapping.clone()).or_insert_with(|| {
                    let mapping = mapping.clone();
                    Box::pin(async move { self.run_mapping(command, &mapping).await })
                });
            }
            let mut routes: FuturesUnordered<_> = active.values_mut().collect();
            loop {
                tokio::select! {
                    Some(()) = routes.next(), if !routes.is_empty() => {}
                    changed = updates.changed() => {
                        if changed.is_err() { return; }
                        let current = updates.borrow_and_update();
                        // 其他实例变更时保留本实例的监听和正在传输的工作连接。
                        if current.as_deref().unwrap_or(&self.mappings).for_provider(provider) != mappings {
                            break;
                        }
                    }
                }
            }
        }
    }

    /// 在端口重新获得授权或空闲时重新挂载同一条映射。
    async fn run_mapping(&self, command: &Arc<Command>, mapping: &Mapping) {
        let identity = &command.identity;
        let mut retry = RETRY_INTERVAL;
        // 按端口错开重试，避免大量失效授权同时竞争管理写锁。
        let stagger = Duration::from_millis(u64::from(mapping.listen_port % 997));
        loop {
            // 授权和端口占用由共用端口池在租用时一并验证。
            let outcome = match mapping.protocol {
                Protocol::Tcp => match self
                    .ingress
                    .reserve_compat_tcp(
                        &self.state,
                        &identity.owner,
                        &identity.provider_id,
                        mapping.listen_port,
                    )
                    .await
                {
                    Ok(lease) => {
                        retry = RETRY_INTERVAL;
                        self.run_tcp(command, mapping, lease).await
                    }
                    Err(error) => Err(error.into()),
                },
                Protocol::Udp => match self
                    .ingress
                    .reserve_compat_udp(
                        &self.state,
                        &identity.owner,
                        &identity.provider_id,
                        mapping.listen_port,
                    )
                    .await
                {
                    Ok(lease) => {
                        retry = RETRY_INTERVAL;
                        self.run_udp(command, mapping, lease).await
                    }
                    Err(error) => Err(error.into()),
                },
            };
            if let Err(error) = outcome {
                tracing::debug!(provider = %identity.provider_id, port = mapping.listen_port, protocol = ?mapping.protocol, %error, "中微子映射等待可用端口");
                if retry == RETRY_INTERVAL {
                    let detail = format!(
                        "{:?} port {} unavailable",
                        mapping.protocol, mapping.listen_port
                    );
                    if let Ok(rejected) = ProxyMessage::error(2, "connect failed", &detail) {
                        let _ = command.outgoing.try_send(rejected);
                    }
                }
            }
            sleep(retry + stagger).await;
            retry = (retry * 2).min(MAX_RETRY_INTERVAL);
        }
    }

    /// 接收 TCP 访问者，并在端口撤销时同时取消所有连接。
    async fn run_tcp(
        &self,
        command: &Arc<Command>,
        mapping: &Mapping,
        lease: CompatPort<TcpListener>,
    ) -> Result<()> {
        let mut revoked = lease.revoked();
        let mut active = FuturesUnordered::new();
        loop {
            tokio::select! {
                biased;
                _ = revoked.wait_for(|revoked| *revoked) => return Ok(()),
                Some(result) = active.next() => log_visitor_exit(result),
                accepted = tunnel_transport::accept_tcp(lease.socket()) => {
                    let (visitor, _) = accepted.context("接受中微子 TCP 访问者")?;
                    if active.len() < PER_PORT_VISITORS && let Ok(permit) = self.visitors.try_acquire() {
                        active.push(async move {
                            let _permit = permit;
                            self.forward_tcp(command, mapping, visitor).await
                        });
                    }
                }
            }
        }
    }

    /// 按服务器配置请求 TCP 工作连接并开始全双工转发。
    async fn forward_tcp(
        &self,
        command: &Arc<Command>,
        mapping: &Mapping,
        visitor: TcpStream,
    ) -> Result<()> {
        let id = Uuid::new_v4();
        let visitor_id = id.simple().to_string();
        let target = format!("{}:{}", mapping.target_host, mapping.target_port);
        let open = message(TYPE_CONNECT, visitor_id.clone(), target.into_bytes());
        let work = self.sessions.request(command, id, open, None).await?;
        relay_tcp(visitor, work, &visitor_id).await
    }

    /// 以独立工作通道处理每一个 UDP 请求，回包只发给该请求的来源。
    async fn run_udp(
        &self,
        command: &Arc<Command>,
        mapping: &Mapping,
        lease: CompatPort<UdpSocket>,
    ) -> Result<()> {
        let mut revoked = lease.revoked();
        let listener = lease.socket();
        let mut active = FuturesUnordered::new();
        let mut buffer = vec![0_u8; MAX_UDP + 1];
        loop {
            tokio::select! {
                biased;
                _ = revoked.wait_for(|revoked| *revoked) => return Ok(()),
                Some(result) = active.next() => log_visitor_exit(result),
                received = listener.recv_from(&mut buffer) => {
                    let (len, source) = received.context("读取中微子 UDP 访问数据报")?;
                    if len > MAX_UDP || source.port() == 0 || source.ip().is_multicast() || source.ip().is_unspecified() {
                        continue;
                    }
                    if active.len() < PER_PORT_VISITORS && let Ok(permit) = self.visitors.try_acquire() {
                        let payload = buffer[..len].to_vec();
                        active.push(async move {
                            let _permit = permit;
                            self.forward_udp(command, mapping, listener, source, payload).await
                        });
                    }
                }
            }
        }
    }

    /// 按映射的响应数量及时限，收取一条 UDP 请求对应的回包。
    async fn forward_udp(
        &self,
        command: &Arc<Command>,
        mapping: &Mapping,
        listener: &UdpSocket,
        source: SocketAddr,
        payload: Vec<u8>,
    ) -> Result<()> {
        let id = Uuid::new_v4();
        let mut info = UdpBaseInfo {
            visitor_id: id.simple().to_string(),
            visitor_ip: None,
            visitor_port: None,
            server_port: i32::from(mapping.listen_port),
            target_ip: mapping.target_host.clone(),
            target_port: i32::from(mapping.target_port),
            proxy_responses: None,
            proxy_timeout_ms: None,
        };
        let open = message(TYPE_UDP_CONNECT, serde_json::to_string(&info)?, Vec::new());
        let mut work = self
            .sessions
            .request(command, id, open, Some(&info))
            .await?;
        info.visitor_ip = Some(source.ip().to_string());
        info.visitor_port = Some(i32::from(source.port()));
        info.proxy_responses = Some(mapping.udp_responses);
        info.proxy_timeout_ms = Some(mapping.udp_timeout_ms);
        let mut credit = ((payload.len() + HEADER_BUDGET) * RESPONSE_MULTIPLIER).min(MAX_CREDIT);
        let upload = message(TYPE_UDP_TRANSFER, serde_json::to_string(&info)?, payload);
        work.writer.write_message(&upload).await?;
        drop(upload);
        if mapping.udp_timeout_ms > 0 && mapping.udp_responses > 0 {
            let deadline = Duration::from_millis(mapping.udp_timeout_ms.try_into()?);
            let response = timeout(deadline, async {
                let mut responses = 0;
                while responses < mapping.udp_responses {
                    let reply = work.reader.read_message().await?;
                    match reply.message_type {
                        TYPE_HEARTBEAT => {
                            work.writer
                                .write_message(&ProxyMessage::heartbeat())
                                .await?
                        }
                        TYPE_UDP_DISCONNECT => break,
                        TYPE_UDP_TRANSFER => {
                            verify_udp_reply(&reply, &info)?;
                            responses += 1;
                            if let Some(remaining) =
                                credit.checked_sub(reply.data.len() + HEADER_BUDGET)
                            {
                                listener.send_to(&reply.data, source).await?;
                                credit = remaining;
                            }
                        }
                        _ => bail!("中微子 UDP 工作连接收到不支持的消息"),
                    }
                }
                Ok(())
            })
            .await;
            if let Ok(result) = response {
                result?;
            }
        }
        work.writer.shutdown().await
    }
}

/// 在工作通道上并行收发 TCP 载荷，收到关闭帧后结束访问连接。
async fn relay_tcp(visitor: TcpStream, work: NeutrinoConnection, visitor_id: &str) -> Result<()> {
    let (mut from_visitor, mut to_visitor) = visitor.into_split();
    let NeutrinoConnection {
        mut reader,
        mut writer,
        ..
    } = work;
    let heartbeat = Notify::new();
    let upload = async {
        let mut buffer = vec![0_u8; TCP_CHUNK_SIZE];
        loop {
            tokio::select! {
                _ = heartbeat.notified() => writer.write_message(&ProxyMessage::heartbeat()).await?,
                received = from_visitor.read(&mut buffer) => {
                    let len = received.context("读取中微子 TCP 访问数据")?;
                    if len == 0 {
                        let close = message(TYPE_DISCONNECT, visitor_id.to_owned(), Vec::new());
                        writer.write_message(&close).await?;
                        return writer.shutdown().await;
                    }
                    let transfer = message(TYPE_TRANSFER, visitor_id.to_owned(), buffer[..len].to_vec());
                    writer.write_message(&transfer).await?;
                }
            }
        }
    };
    let download = async {
        loop {
            let reply = timeout(WORK_IDLE, reader.read_message())
                .await
                .context("中微子 TCP 工作连接空闲超时")??;
            // 工作通道已有唯一归属。原版在目标先发数据时可能尚未设置 info。
            let matches_visitor = reply.info.is_empty() || reply.info == visitor_id;
            match reply.message_type {
                TYPE_HEARTBEAT => heartbeat.notify_one(),
                TYPE_DISCONNECT if matches_visitor => {
                    to_visitor.shutdown().await?;
                    return Ok(());
                }
                TYPE_TRANSFER if matches_visitor => {
                    timeout(VISITOR_WRITE_TIMEOUT, to_visitor.write_all(&reply.data))
                        .await
                        .context("写入中微子 TCP 访问连接超时")??;
                }
                _ => bail!("中微子 TCP 工作连接收到不匹配的消息"),
            }
        }
    };
    tokio::select! {
        result = upload => result,
        result = download => result,
    }
}

/// 要求 UDP 回包与原始访问者及映射一致。
fn verify_udp_reply(reply: &ProxyMessage, expected: &UdpBaseInfo) -> Result<()> {
    ensure!(reply.data.len() <= MAX_UDP, "中微子 UDP 回包超过长度上限");
    let actual: UdpBaseInfo = serde_json::from_str(&reply.info).context("解析中微子 UDP 回包")?;
    ensure!(
        actual.visitor_id == expected.visitor_id
            && actual.visitor_ip == expected.visitor_ip
            && actual.visitor_port == expected.visitor_port
            && actual.server_port == expected.server_port
            && actual.target_ip == expected.target_ip
            && actual.target_port == expected.target_port,
        "中微子 UDP 回包与请求不匹配"
    );
    Ok(())
}

/// 组装一个由本端发出的访问者业务帧。
fn message(message_type: u8, info: String, data: Vec<u8>) -> ProxyMessage {
    ProxyMessage {
        message_type,
        serial_number: 0,
        info,
        data,
    }
}

/// 记录访问者错误，继续接受同一端口的后续访问者。
fn log_visitor_exit(result: Result<()>) {
    if let Err(error) = result {
        tracing::debug!(%error, "中微子访问连接已结束");
    }
}
