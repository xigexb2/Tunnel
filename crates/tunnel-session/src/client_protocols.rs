//! 每个已认证客户端保留最近一次控制协议观测。

use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

const QUEUE_CAPACITY: usize = 256;
const RECORD_BYTES: usize = 9;

#[derive(Clone, Copy)]
pub struct ClientProtocol {
    pub generation: u8,
    pub connected_at_ms: i64,
}

#[derive(Default)]
pub struct ClientProtocols {
    storage: Option<Storage>,
}

struct Storage {
    root: Arc<Path>,
    queue: mpsc::Sender<Command>,
}

enum Command {
    Record(Uuid, ClientProtocol),
    Remove(Uuid),
    Flush(oneshot::Sender<()>),
}

impl ClientProtocols {
    pub fn open(root: PathBuf) -> Self {
        let root = Arc::<Path>::from(root);
        let (queue, receiver) = mpsc::channel(QUEUE_CAPACITY);
        tokio::spawn(write_records(root.clone(), receiver));
        Self {
            storage: Some(Storage { root, queue }),
        }
    }

    /// 握手结束后投递一次，磁盘拥塞时连接仍可继续。
    fn record(&self, device: &str, generation: u8) {
        let (Some(storage), Ok(device)) = (&self.storage, Uuid::parse_str(device)) else {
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
        let (Some(storage), Ok(device)) = (&self.storage, Uuid::parse_str(device)) else {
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

    pub async fn read<'a>(
        &self,
        devices: impl Iterator<Item = &'a str>,
    ) -> HashMap<Uuid, ClientProtocol> {
        let Some(storage) = &self.storage else {
            return HashMap::new();
        };
        let devices: Vec<_> = devices
            .filter_map(|device| Uuid::parse_str(device).ok())
            .collect();
        let root = storage.root.clone();
        tokio::task::spawn_blocking(move || {
            devices
                .into_iter()
                .filter_map(|device| load(&record_path(&root, device)).map(|row| (device, row)))
                .collect()
        })
        .await
        .unwrap_or_default()
    }

    /// 调用方在退出时限制等待时间，队列里的记录按先后顺序提交。
    pub async fn flush(&self) {
        if let Some(storage) = &self.storage {
            let (reply, done) = oneshot::channel();
            if storage.queue.send(Command::Flush(reply)).await.is_ok() {
                let _ = done.await;
            }
        }
    }
}

impl crate::State {
    /// 只记录已成功握手且仍在控制索引中的连接，与删除客户端互斥。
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

async fn write_records(root: Arc<Path>, mut queue: mpsc::Receiver<Command>) {
    while let Some(command) = queue.recv().await {
        let (device, observation) = match command {
            Command::Record(device, observation) => (device, Some(observation)),
            Command::Remove(device) => (device, None),
            Command::Flush(reply) => {
                let _ = reply.send(());
                continue;
            }
        };
        let root = root.clone();
        let result = tokio::task::spawn_blocking(move || match observation {
            Some(observation) => save(&root, device, observation),
            None => remove(&root, device),
        });
        match result.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::warn!(%device, %error, "保存或清理客户端协议观测失败"),
            Err(error) => tracing::warn!(%device, %error, "客户端协议观测任务中断"),
        }
    }
}

fn remove(root: &Path, device: Uuid) -> io::Result<()> {
    match fs::remove_file(record_path(root, device)) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn record_path(root: &Path, device: Uuid) -> PathBuf {
    root.join(device.to_string())
}

fn load(path: &Path) -> Option<ClientProtocol> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() != RECORD_BYTES as u64 {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut record = [0; RECORD_BYTES];
    file.read_exact(&mut record).ok()?;
    let generation = record[0];
    let connected_at_ms = i64::from_be_bytes(record[1..].try_into().ok()?);
    (generation != 0 && connected_at_ms > 0).then_some(ClientProtocol {
        generation,
        connected_at_ms,
    })
}

fn save(root: &Path, device: Uuid, observation: ClientProtocol) -> io::Result<()> {
    let path = record_path(root, device);
    if load(&path).is_some_and(|last| last.connected_at_ms > observation.connected_at_ms) {
        return Ok(());
    }
    fs::create_dir_all(root)?;
    let temporary = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        file.write_all(&[observation.generation])?;
        file.write_all(&observation.connected_at_ms.to_be_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, &path)?;
        #[cfg(unix)]
        File::open(root)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
