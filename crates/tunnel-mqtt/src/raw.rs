//! 用有序分片承载 TLS 字节流，并管理引导主题和轮换主题的接收范围

use std::{
    collections::{BTreeMap, VecDeque},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use bytes::{BufMut, Bytes, BytesMut};
use rumqttc::{AsyncClient, Publish, PublishNotice, PublishOptions, QoS};
use tokio::{
    io::{self, AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf},
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::{Instant, sleep_until, timeout},
};
use uuid::Uuid;

use crate::{BrokerConfig, PeerTopics, broker, topics::Role};

const CHUNK: usize = 16 * 1024;
const BUFFER: usize = 64 * 1024;
const HEADER: usize = 24;
const REORDER_LIMIT: u64 = 128;
const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// 已订阅引导主题的连接，服务端从首个有效握手分片确定尝试代次
pub(crate) struct Link {
    stream: DuplexStream,
    attempt: watch::Receiver<Option<Uuid>>,
    transport: Transport,
}

/// 独占持有订阅路由与后台任务，释放时取消关联 MQTT 处理
pub(crate) struct Transport {
    routing: broker::Routing,
    allowed: watch::Sender<InboundTopics>,
    /// 发布侧读取的发送主题，切换时沿用同一字节流序号
    pub outgoing: watch::Sender<String>,
    drained: oneshot::Receiver<()>,
    _worker: AbortOnDrop,
}

struct InboundTopics {
    current: String,
    next: Option<String>,
}

impl InboundTopics {
    fn accepts(&self, packet: &Publish) -> bool {
        let topic = packet.topic.as_ref();
        packet.qos == QoS::AtLeastOnce
            && (self.current.as_bytes() == topic
                || self
                    .next
                    .as_ref()
                    .is_some_and(|next| next.as_bytes() == topic))
    }
}

impl Transport {
    /// 等待本地方向读取完所有字节并获得对应的 Broker PUBACK
    pub async fn drain(&mut self) -> Result<()> {
        (&mut self.drained).await.context("MQTT 发送队列未能排空")
    }

    pub async fn subscribe_next(&mut self, topic: &str) -> Result<()> {
        // 订阅成功后对端即可发送，新主题须在发起订阅前进入接收白名单。
        self.allowed
            .send_modify(|topics| topics.next = Some(topic.to_owned()));
        self.routing.subscribe(topic).await
    }

    pub async fn retire(&mut self, current: &str, next: &str) -> Result<()> {
        self.routing.unsubscribe(current).await?;
        self.allowed.send_replace(InboundTopics {
            current: next.to_owned(),
            next: None,
        });
        Ok(())
    }
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Link {
    pub async fn open(
        config: &BrokerConfig,
        peer: &PeerTopics,
        role: Role,
        connected: impl FnOnce() + Send + 'static,
    ) -> Result<Self> {
        peer.validate()?;
        let topics = peer.pair(role, None);
        let (mut routing, client, incoming, events) = broker::open(config, connected).await?;
        let (outgoing, route) = watch::channel(topics.outgoing);
        let (allowed, accepted_topics) = watch::channel(InboundTopics {
            current: topics.incoming.clone(),
            next: None,
        });
        let attempt = match role {
            Role::Client => Some(Uuid::new_v4()),
            Role::Server => None,
        };
        let (attempt_tx, attempt_rx) = watch::channel(attempt);
        let (stream, local) = io::duplex(BUFFER);
        let (reader, writer) = io::split(local);
        let write_attempt = attempt_rx.clone();
        let (drain_complete, drained) = oneshot::channel();
        let worker = tokio::spawn(async move {
            let result = tokio::try_join!(
                events,
                copy_incoming(incoming, writer, attempt_tx, accepted_topics),
                async {
                    copy_outgoing(reader, client, route, write_attempt).await?;
                    // 写方向收尾后仍驱动 Broker 和对端输入，直至会话持有者释放连接
                    let _ = drain_complete.send(());
                    Ok(())
                },
            );
            if let Err(error) = result {
                tracing::debug!(reason = %error, "MQTT 字节传输关闭");
            }
        });
        let worker = AbortOnDrop(worker);
        routing.subscribe(&topics.incoming).await?;
        Ok(Self {
            stream,
            attempt: attempt_rx,
            transport: Transport {
                routing,
                allowed,
                outgoing,
                drained,
                _worker: worker,
            },
        })
    }

    /// 等待引导主题上的零序号分片，外层决定监听与取消时机
    pub async fn wait_for_peer(&mut self) -> Result<()> {
        self.attempt
            .wait_for(Option::is_some)
            .await
            .context("MQTT 握手订阅已关闭")?;
        Ok(())
    }

    pub fn into_stream(self) -> (DuplexStream, Transport) {
        (self.stream, self.transport)
    }
}

async fn copy_outgoing(
    mut reader: ReadHalf<DuplexStream>,
    client: AsyncClient,
    route: watch::Receiver<String>,
    mut attempt: watch::Receiver<Option<Uuid>>,
) -> Result<()> {
    let attempt = (*attempt.wait_for(Option::is_some).await?).context("缺少 MQTT 握手代次")?;
    let mut seq = 0u64;
    let mut data = vec![0; CHUNK];
    let mut pending = VecDeque::with_capacity(broker::MQTT_QUEUE);
    loop {
        let size = reader.read(&mut data).await?;
        if size == 0 {
            break;
        }
        if pending.len() == broker::MQTT_QUEUE
            && let Some(notice) = pending.pop_front()
        {
            timeout(IO_TIMEOUT, confirm_publish(notice))
                .await
                .context("MQTT 发布确认超时")??;
        }
        let mut payload = BytesMut::with_capacity(HEADER + size);
        payload.put_slice(attempt.as_bytes());
        payload.put_u64(seq);
        payload.put_slice(&data[..size]);
        let topic = route.borrow().clone();
        let notice = timeout(
            IO_TIMEOUT,
            client.publish_tracked(topic, payload.freeze(), PublishOptions::at_least_once()),
        )
        .await
        .context("MQTT 发送队列持续满载")??;
        pending.push_back(notice);
        seq = seq.checked_add(1).context("MQTT 发送序号已耗尽")?;
    }
    timeout(IO_TIMEOUT, async {
        for notice in pending {
            confirm_publish(notice).await?;
        }
        Ok(())
    })
    .await
    .context("MQTT 发送队列排空超时")?
}

async fn confirm_publish(notice: PublishNotice) -> Result<()> {
    notice
        .wait_completion_async()
        .await
        .map_err(|_| anyhow::anyhow!("MQTT Broker 未确认发布"))
}

async fn copy_incoming(
    mut incoming: mpsc::Receiver<Publish>,
    mut writer: WriteHalf<DuplexStream>,
    attempt: watch::Sender<Option<Uuid>>,
    accepted_topics: watch::Receiver<InboundTopics>,
) -> Result<()> {
    let mut stream = Ordered::default();
    loop {
        let packet = if let Some(deadline) = stream.gap_deadline {
            tokio::select! {
                biased;
                _ = sleep_until(deadline) => bail!("MQTT 字节流缺帧超时"),
                packet = incoming.recv() => packet,
            }
        } else {
            incoming.recv().await
        };
        let Some(packet) = packet else {
            return Ok(());
        };
        if !accepted_topics.borrow().accepts(&packet) {
            continue;
        }
        if let Some((id, seq, data)) = unpack(packet.payload) {
            let expected = *attempt.borrow();
            match expected {
                Some(expected) if expected == id => {}
                None if seq == 0 => {
                    attempt.send_replace(Some(id));
                }
                _ => continue,
            }
            stream.push(seq, data, &mut writer).await?;
        }
    }
}

// 分片头由 16 字节握手代次和网络字节序的 8 字节序号构成
fn unpack(payload: Bytes) -> Option<(Uuid, u64, Bytes)> {
    if !(HEADER + 1..=HEADER + CHUNK).contains(&payload.len()) {
        return None;
    }
    let id = Uuid::from_slice(&payload[..16]).ok()?;
    let seq = u64::from_be_bytes(payload[16..HEADER].try_into().ok()?);
    Some((id, seq, payload.slice(HEADER..)))
}

#[derive(Default)]
/// 消除 QoS 1 重复分片，并在有限窗口内恢复跨主题分片顺序
struct Ordered {
    next: u64,
    pending: BTreeMap<u64, Bytes>,
    gap_deadline: Option<Instant>,
}

impl Ordered {
    async fn push(
        &mut self,
        seq: u64,
        data: Bytes,
        writer: &mut WriteHalf<DuplexStream>,
    ) -> Result<()> {
        if seq < self.next {
            return Ok(());
        }
        ensure!(seq - self.next <= REORDER_LIMIT, "MQTT 字节流超出重排窗口");
        // 重复的乱序分片不能延长缺帧期限，填补缺口后才重新计时
        if seq > self.next {
            self.pending.entry(seq).or_insert(data);
            self.gap_deadline
                .get_or_insert_with(|| Instant::now() + IO_TIMEOUT);
            return Ok(());
        }
        write_chunk(writer, &data).await?;
        self.advance()?;
        while let Some(chunk) = self.pending.remove(&self.next) {
            write_chunk(writer, &chunk).await?;
            self.advance()?;
        }
        self.gap_deadline = (!self.pending.is_empty()).then(|| Instant::now() + IO_TIMEOUT);
        Ok(())
    }

    fn advance(&mut self) -> Result<()> {
        self.next = self.next.checked_add(1).context("MQTT 接收序号已耗尽")?;
        Ok(())
    }
}

async fn write_chunk(writer: &mut WriteHalf<DuplexStream>, data: &[u8]) -> Result<()> {
    timeout(IO_TIMEOUT, writer.write_all(data))
        .await
        .context("MQTT 接收端持续满载")??;
    Ok(())
}
