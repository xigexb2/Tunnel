//! 将已认证客户端的最近一次控制协议观测保存在业务数据库中

use anyhow::Result;
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock, Weak},
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};
use tunnel_storage::Database;
use uuid::Uuid;

const NAMESPACE: &str = "client-protocol";
const QUEUE_CAPACITY: usize = 256;
const READ_BATCH: usize = 128;
const RECORD_BYTES: usize = 9;

#[derive(Clone, Copy)]
pub struct ClientProtocol {
    pub generation: u8,
    /// 最近一次控制连接认证成功的 Unix 毫秒时间
    pub connected_at_ms: i64,
}

#[derive(Default)]
pub struct ClientProtocols {
    storage: OnceLock<Storage>,
}

struct Storage {
    state: Weak<crate::State>,
    queue: mpsc::Sender<Command>,
}

enum Command {
    Record(Uuid, ClientProtocol),
    Remove(Uuid),
    Flush(oneshot::Sender<()>),
}

impl ClientProtocols {
    /// 启动有界采集队列，后台任务随网关运行状态释放
    pub fn start(&self, state: &Arc<crate::State>) {
        self.storage.get_or_init(|| {
            let state = Arc::downgrade(state);
            let (queue, receiver) = mpsc::channel(QUEUE_CAPACITY);
            tokio::spawn(write_records(state.clone(), receiver));
            Storage { state, queue }
        });
    }

    /// 握手结束后投递一次，数据库拥塞时连接仍可继续
    fn record(&self, device: &str, generation: u8) {
        let (Some(storage), Ok(device)) = (self.storage.get(), Uuid::parse_str(device)) else {
            return;
        };
        let observation = ClientProtocol {
            generation,
            connected_at_ms: crate::history::now_ms(),
        };
        if generation != 0
            && let Err(error) = storage.queue.try_send(Command::Record(device, observation))
        {
            tracing::warn!(device = %device, %error, "客户端协议观测写入队列不可用");
        }
    }

    pub(crate) async fn remove(&self, device: &str) {
        let (Some(storage), Ok(device)) = (self.storage.get(), Uuid::parse_str(device)) else {
            return;
        };
        if !matches!(
            tokio::time::timeout(
                Duration::from_secs(1),
                storage.queue.send(Command::Remove(device))
            )
            .await,
            Ok(Ok(()))
        ) {
            tracing::warn!(%device, "客户端协议观测清理未入队");
        }
    }

    /// 按批读取已授权客户端的观测，单次查询只使用一个数据库连接
    pub async fn read<'a>(
        &self,
        devices: impl Iterator<Item = &'a str>,
    ) -> HashMap<Uuid, ClientProtocol> {
        let Some(state) = self
            .storage
            .get()
            .and_then(|storage| storage.state.upgrade())
        else {
            return HashMap::new();
        };
        let mut devices = devices
            .filter_map(|device| Uuid::parse_str(device).ok())
            .map(|device| device.to_string());
        let mut observations = HashMap::new();
        let mut keys = Vec::with_capacity(READ_BATCH);
        loop {
            keys.extend(devices.by_ref().take(READ_BATCH));
            if keys.is_empty() {
                break;
            }
            let records = match state.db.runtime_values_for_keys(NAMESPACE, &keys).await {
                Ok(records) => records,
                Err(error) => {
                    tracing::warn!(%error, "读取客户端协议观测失败");
                    break;
                }
            };
            for (key, record) in records {
                if let (Ok(device), Some(observation)) = (Uuid::parse_str(&key), decode(&record)) {
                    observations.insert(device, observation);
                }
            }
            keys.clear();
        }
        observations
    }

    /// 等待队列中先入队的数据库写入结束，调用方负责设定退出期限
    pub async fn flush(&self) {
        if let Some(storage) = self.storage.get() {
            let (reply, done) = oneshot::channel();
            if storage.queue.send(Command::Flush(reply)).await.is_ok() {
                let _ = done.await;
            }
        }
    }
}

impl crate::State {
    /// 只记录已成功握手且仍在控制索引中的连接，与删除客户端互斥
    pub async fn record_client_protocol(&self, device: &str, session: Uuid, generation: u8) {
        let controls = self.controls.lock().await;
        if controls
            .get(device)
            .is_some_and(|control| control.generation == session)
        {
            self.client_protocols.record(device, generation);
        }
    }
}

fn decode(value: &[u8]) -> Option<ClientProtocol> {
    let record: &[u8; RECORD_BYTES] = value.try_into().ok()?;
    let generation = record[0];
    let connected_at_ms = i64::from_be_bytes(record[1..].try_into().ok()?);
    (generation != 0 && connected_at_ms > 0).then_some(ClientProtocol {
        generation,
        connected_at_ms,
    })
}

async fn write_records(state: Weak<crate::State>, mut queue: mpsc::Receiver<Command>) {
    while let Some(command) = queue.recv().await {
        let Some(state) = state.upgrade() else {
            return;
        };
        let db = &state.db;
        let (device, result) = match command {
            Command::Record(device, observation) => (device, save(db, device, observation).await),
            Command::Remove(device) => (
                device,
                db.remove_runtime_value(NAMESPACE, &device.to_string())
                    .await,
            ),
            Command::Flush(reply) => {
                let _ = reply.send(());
                continue;
            }
        };
        if let Err(error) = result {
            tracing::warn!(%device, %error, "保存或清理客户端协议观测失败");
        }
    }
}

async fn save(db: &Database, device: Uuid, observation: ClientProtocol) -> Result<()> {
    let key = device.to_string();
    if db
        .runtime_value(NAMESPACE, &key)
        .await?
        .as_deref()
        .and_then(decode)
        .is_some_and(|last| last.connected_at_ms > observation.connected_at_ms)
    {
        return Ok(());
    }
    let mut record = [0; RECORD_BYTES];
    record[0] = observation.generation;
    record[1..].copy_from_slice(&observation.connected_at_ms.to_be_bytes());
    db.set_runtime_value(NAMESPACE, &key, &record).await
}
