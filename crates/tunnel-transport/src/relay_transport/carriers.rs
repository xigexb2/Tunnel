//! 为同一协议和压缩组合分配独立物理连接，每个槽单独串行化拨号与替换
//!
//! 创建时间：2026-12-30T12:05:38+08:00
//! 版本：0.0.9
//! 作者：xigexb

use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Mutex;

pub(super) struct Carriers<T> {
    slots: Box<[Mutex<Option<T>>]>,
    cursor: AtomicUsize,
}

impl<T> Carriers<T> {
    /// 未配置预热时仍保留一个按需建立的复用槽
    pub(super) fn new(pool_size: u8) -> Self {
        Self {
            slots: (0..pool_size.max(1)).map(|_| Mutex::new(None)).collect(),
            cursor: AtomicUsize::new(0),
        }
    }

    /// 游标只分配起点，连接状态由各自的锁发布，计数回绕不影响槽的所有权
    pub(super) fn candidates(&self) -> impl Iterator<Item = &Mutex<Option<T>>> {
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % self.slots.len();
        let (before, after) = self.slots.split_at(start);
        after.iter().chain(before)
    }
}
