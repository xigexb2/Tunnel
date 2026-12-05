//! 管理账号动态码校验频率，覆盖登录、绑定和敏感操作。
//!
//! 创建时间：2026-12-05T15:52:29+08:00
//! 版本：0.0.1
//! 作者：xigexb

use crate::State;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

/// 每个账号从本轮首次尝试开始计算的额度窗口。
const WINDOW: Duration = Duration::from_secs(60);
/// 窗口内允许发起的动态码和恢复码校验总数。
const MAX_ATTEMPTS: u8 = 8;
/// 当前网关进程可跟踪的账号数量上限。
const CAPACITY: usize = 4096;

/// 由运行状态的互斥锁保护，每个账号独立记录窗口截止时间和已用次数。
#[derive(Default)]
pub(crate) struct Attempts {
    entries: HashMap<String, (Instant, u8)>,
    next_prune: Option<Instant>,
}

impl State {
    /// 为同一账号共享的第二因素额度预留一次尝试，满额时返回假。
    ///
    /// # Cancel safety
    ///
    /// 等待互斥锁时取消不会扣减。额度扣减后保留到当前窗口到期。
    pub async fn allow_totp_attempt(&self, username: &str) -> bool {
        let mut attempts = self.account_verification.lock().await;
        let now = Instant::now();
        // 以固定间隔清理进程内记录，避免每次校验遍历全部账号。
        if attempts.next_prune.is_none_or(|next| now >= next) {
            attempts.entries.retain(|_, (deadline, _)| *deadline > now);
            attempts.next_prune = Some(now + Duration::from_secs(1));
        }
        if let Some((deadline, used)) = attempts.entries.get_mut(username) {
            if now >= *deadline {
                *deadline = now + WINDOW;
                *used = 0;
            }
            if *used >= MAX_ATTEMPTS {
                return false;
            }
            *used += 1;
            return true;
        }
        if attempts.entries.len() >= CAPACITY {
            return false;
        }
        attempts
            .entries
            .insert(username.to_owned(), (now + WINDOW, 1));
        true
    }
}
