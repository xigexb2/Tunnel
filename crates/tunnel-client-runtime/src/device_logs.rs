//! 设备事件留存与有界控制通道上报。

mod archive;

use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
};

use tokio::{sync::mpsc, task::JoinHandle};
use tunnel_protocol::{
    Request,
    device_logs::{Event, MAX_BATCH, Record},
};
use uuid::Uuid;

const MAX_PENDING: usize = 256;
const ARCHIVE_QUEUE: usize = 256;

/// 共享有界事件队列，控制面确认与本地归档独立推进
#[derive(Clone)]
pub struct DeviceLogCapture {
    journal: Arc<Mutex<Journal>>,
    archive: mpsc::Sender<Record>,
}

/// 设备事件归档的结束句柄，写入任务独立持有文件锁
pub struct DeviceLogArchive(JoinHandle<std::io::Result<()>>);

#[derive(Default)]
struct Journal {
    queued: VecDeque<Record>,
    dropped: u32,
    in_flight: Option<Batch>,
}

struct Batch {
    id: Uuid,
    records: Vec<Record>,
    dropped: u32,
}

impl DeviceLogCapture {
    /// 文件写入在单独阻塞任务进行，控制收发和工作任务只提交固定字段。
    pub fn open(directory: PathBuf) -> (Self, DeviceLogArchive) {
        let (archive, records) = mpsc::channel(ARCHIVE_QUEUE);
        let writer = tokio::task::spawn_blocking(move || archive::write(&directory, records));
        (
            Self {
                journal: Arc::default(),
                archive,
            },
            DeviceLogArchive(writer),
        )
    }

    pub(super) fn record(&self, event: Event) {
        crate::service::console::device_event(event);
        let record = Record {
            occurred_at: tunnel_pki::now(),
            event,
        };
        let mut journal = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
        if journal.queued.len() == MAX_PENDING {
            journal.queued.pop_front();
            journal.dropped = journal.dropped.saturating_add(1);
        }
        journal.queued.push_back(record);
        let _ = self.archive.try_send(record);
    }

    /// 上传后的批次保留 ID、内容和丢弃数，直至网关确认持久化。
    pub(super) fn batch(&self) -> Option<Request> {
        let mut journal = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
        if journal.in_flight.is_none() {
            if journal.queued.is_empty() && journal.dropped == 0 {
                return None;
            }
            let count = journal.queued.len().min(MAX_BATCH);
            let records = journal.queued.drain(..count).collect();
            let dropped = std::mem::take(&mut journal.dropped);
            journal.in_flight = Some(Batch {
                id: Uuid::new_v4(),
                records,
                dropped,
            });
        }
        journal.in_flight.as_ref().map(|batch| Request::DeviceLogs {
            batch_id: batch.id,
            records: batch.records.clone(),
            dropped: batch.dropped,
        })
    }

    pub(super) fn acknowledge(&self, id: Uuid) {
        let mut journal = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
        if journal
            .in_flight
            .as_ref()
            .is_some_and(|batch| batch.id == id)
        {
            journal.in_flight = None;
        }
    }
}

impl DeviceLogArchive {
    /// 释放所有事件捕获句柄后等待归档写完并同步活动文件
    pub async fn finish(self) {
        if self.0.await.is_err() {
            crate::audit::failure(
                "client",
                "local_log",
                "device_event.archive",
                "failure",
                "reason=archive_task_exit",
            );
        }
    }
}
