//! 在 Linux 上读取本进程的实际资源使用量

/// 一次采样取得的进程资源计数，保留缺失或平台不支持的状态
#[derive(Default)]
pub(super) struct Snapshot {
    pub(super) resident_bytes: Option<u64>,
    pub(super) open_fds: Option<u64>,
    pub(super) max_fds: Option<u64>,
}

impl Snapshot {
    /// 读取当前进程资源采样，无法取得的值保留为空
    pub(super) async fn read() -> Self {
        #[cfg(target_os = "linux")]
        {
            let (status, limits, open_fds) = tokio::join!(
                tokio::fs::read_to_string("/proc/self/status"),
                tokio::fs::read_to_string("/proc/self/limits"),
                open_fd_count(),
            );
            Self {
                resident_bytes: status.ok().as_deref().and_then(resident_bytes),
                open_fds,
                max_fds: limits.ok().as_deref().and_then(max_fds),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::default()
        }
    }
}

#[cfg(target_os = "linux")]
fn resident_bytes(status: &str) -> Option<u64> {
    let line = status.lines().find_map(|row| row.strip_prefix("VmRSS:"))?;
    let mut values = line.split_ascii_whitespace();
    let size: u64 = values.next()?.parse().ok()?;
    (values.next()? == "kB").then(|| size.saturating_mul(1024))
}

#[cfg(target_os = "linux")]
fn max_fds(limits: &str) -> Option<u64> {
    let row = limits
        .lines()
        .find_map(|row| row.strip_prefix("Max open files"))?;
    row.split_ascii_whitespace().next()?.parse().ok()
}

#[cfg(target_os = "linux")]
async fn open_fd_count() -> Option<u64> {
    let mut directory = tokio::fs::read_dir("/proc/self/fd").await.ok()?;
    let mut count = 0_u64;
    while directory.next_entry().await.ok()?.is_some() {
        count += 1;
    }
    // 目录扫描会占用一个描述符。
    Some(count.saturating_sub(1))
}
