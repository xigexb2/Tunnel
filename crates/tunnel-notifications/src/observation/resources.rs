//! Linux 主机视图与服务数据目录所在文件系统的使用率采样。

use std::path::Path;

#[derive(Default)]
/// CPU、主机内存及数据盘使用率，缺少有效样本的项为空
pub(super) struct Resources {
    cpu: Option<u64>,
    memory: Option<u64>,
    disk: Option<u64>,
}

impl Resources {
    pub(super) fn values(&self) -> [Option<u64>; 3] {
        [self.cpu, self.memory, self.disk]
    }
}

#[derive(Default)]
/// 保留 CPU 上一计数与至多一个未完成的磁盘查询
pub(super) struct Sampler {
    #[cfg(target_os = "linux")]
    previous_cpu: Option<CpuTime>,
    #[cfg(target_os = "linux")]
    disk: Option<tokio::task::JoinHandle<DiskReading>>,
}

impl Sampler {
    pub(super) fn reset_cpu(&mut self) {
        #[cfg(target_os = "linux")]
        {
            self.previous_cpu = None;
        }
    }

    /// 只采样启用的指标，CPU 需要两次连续样本才能计算增量
    pub(super) async fn sample(&mut self, data: &Path, enabled: [bool; 3]) -> Resources {
        #[cfg(target_os = "linux")]
        {
            let [sample_cpu, sample_memory, sample_disk] = enabled;
            let ((current_cpu, memory), disk) = tokio::join!(
                host_usage(sample_cpu, sample_memory),
                disk_reading(&mut self.disk, data, sample_disk),
            );
            let previous = std::mem::replace(&mut self.previous_cpu, current_cpu);
            let cpu = current_cpu.zip(previous).and_then(|(current, previous)| {
                let total = current.total.checked_sub(previous.total)?;
                let idle = current.idle.checked_sub(previous.idle)?;
                percent(total.checked_sub(idle)?, total)
            });
            Resources { cpu, memory, disk }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (data, enabled);
            Resources::default()
        }
    }
}

#[cfg(target_os = "linux")]
async fn host_usage(cpu: bool, memory: bool) -> (Option<CpuTime>, Option<u64>) {
    if !(cpu || memory) {
        return (None, None);
    }
    tokio::task::spawn_blocking(move || {
        (
            cpu.then(cpu_time).flatten(),
            memory.then(memory_usage).flatten(),
        )
    })
    .await
    .unwrap_or_default()
}

#[cfg(target_os = "linux")]
struct DiskReading {
    started_at: tokio::time::Instant,
    usage: Option<u64>,
}

#[cfg(target_os = "linux")]
async fn disk_reading(
    pending: &mut Option<tokio::task::JoinHandle<DiskReading>>,
    data: &Path,
    enabled: bool,
) -> Option<u64> {
    use tokio::time::{Duration, Instant, timeout};

    if !enabled {
        return None;
    }
    const TIMEOUT: Duration = Duration::from_millis(500);
    let job = pending.get_or_insert_with(|| {
        let data = data.to_path_buf();
        let started_at = Instant::now();
        tokio::task::spawn_blocking(move || DiskReading {
            started_at,
            usage: disk_usage(&data),
        })
    });
    // 文件系统阻塞时保留同一个任务，避免每轮叠加阻塞线程。
    let result = timeout(TIMEOUT, job).await.ok()?;
    *pending = None;
    let reading = result.ok()?;
    (reading.started_at.elapsed() <= TIMEOUT)
        .then_some(reading.usage)
        .flatten()
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct CpuTime {
    total: u64,
    idle: u64,
}

#[cfg(target_os = "linux")]
fn cpu_time() -> Option<CpuTime> {
    use std::io::BufRead;

    let file = std::fs::File::open("/proc/stat").ok()?;
    let mut line = String::new();
    std::io::BufReader::new(file).read_line(&mut line).ok()?;
    let mut fields = line.split_ascii_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    // guest 和 guest_nice 已包含在 user 和 nice 中。
    let mut counters = [0_u64; 8];
    for counter in &mut counters {
        *counter = fields.next()?.parse().ok()?;
    }
    Some(CpuTime {
        total: counters.into_iter().try_fold(0_u64, u64::checked_add)?,
        idle: counters[3].checked_add(counters[4])?,
    })
}

#[cfg(target_os = "linux")]
fn memory_usage() -> Option<u64> {
    use std::io::BufRead;

    let file = std::fs::File::open("/proc/meminfo").ok()?;
    let mut total = None;
    let mut available = None;
    for line in std::io::BufReader::new(file).lines() {
        let line = line.ok()?;
        let (key, value) = line.split_once(':')?;
        match key {
            "MemTotal" => total = value.split_ascii_whitespace().next()?.parse::<u64>().ok(),
            "MemAvailable" => {
                available = value.split_ascii_whitespace().next()?.parse::<u64>().ok()
            }
            _ => continue,
        }
        if let (Some(total), Some(available)) = (total, available) {
            return percent(total.checked_sub(available)?, total);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn disk_usage(data: &Path) -> Option<u64> {
    let usage = rustix::fs::statvfs(data).ok()?;
    // 计算普通服务用户可用空间，排除保留给特权用户的块。
    let used = usage.f_blocks.checked_sub(usage.f_bfree)?;
    percent(used, used.checked_add(usage.f_bavail)?)
}

#[cfg(target_os = "linux")]
fn percent(used: u64, total: u64) -> Option<u64> {
    let ratio = (u128::from(used) * 100).checked_div(u128::from(total))?;
    u64::try_from(ratio).ok().filter(|value| *value <= 100)
}
