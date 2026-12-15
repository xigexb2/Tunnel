//! 采集可见主机的 CPU、内存及工作目录所在文件系统，未读取到的值保持缺失。

use std::time::{Duration, Instant};
use sysinfo::{MemoryRefreshKind, System};
use tunnel_protocol::device_resources::{Deployment, Report, Scope};

pub(super) struct Sampler {
    host: System,
    ready_at: Instant,
    #[cfg(target_os = "linux")]
    group: super::cgroup::Sampler,
}

impl Sampler {
    pub(super) fn warm() -> Self {
        let mut host = System::new();
        host.refresh_cpu_usage();
        Self {
            host,
            ready_at: Instant::now()
                + sysinfo::MINIMUM_CPU_UPDATE_INTERVAL
                + Duration::from_millis(10),
            #[cfg(target_os = "linux")]
            group: super::cgroup::Sampler::warm(),
        }
    }

    pub(super) fn report(&mut self) -> Report {
        // 首次 CPU 差分的等待期用于采集内存和磁盘，后续直接复用上次计数器。
        let (disk_used_bytes, disk_total_bytes) = disk_usage().unzip();
        self.host
            .refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
        if let Some(delay) = self.ready_at.checked_duration_since(Instant::now()) {
            std::thread::sleep(delay);
        }
        self.host.refresh_cpu_usage();
        let count = self.host.cpus().len();
        let cores = (1..=65536).contains(&count).then_some(count as f32);
        let cpu = self.host.global_cpu_usage();
        let total = self.host.total_memory();
        let used = self.host.used_memory();
        let memory = (total != 0 && used <= total).then_some((used, total));
        let (memory_used_bytes, memory_total_bytes) = memory.unzip();
        let report = Report {
            deployment: Deployment::Native,
            cpu_scope: if cores.is_some() {
                Scope::Host
            } else {
                Scope::Unknown
            },
            memory_scope: if memory.is_some() {
                Scope::Host
            } else {
                Scope::Unknown
            },
            cpu_percent: (cores.is_some() && cpu.is_finite()).then(|| cpu.clamp(0.0, 100.0)),
            cpu_cores: cores,
            memory_used_bytes,
            memory_total_bytes,
            disk_used_bytes,
            disk_total_bytes,
        };
        #[cfg(target_os = "linux")]
        let report = self.group.apply(report);
        report
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn disk_usage() -> Option<(u64, u64)> {
    let fs = rustix::fs::statvfs(".").ok()?;
    let unit = fs.f_frsize;
    let total = fs.f_blocks.checked_mul(unit)?;
    let free = fs.f_bfree.checked_mul(unit)?;
    (total > 0).then_some((total.checked_sub(free)?, total))
}

#[cfg(windows)]
fn disk_usage() -> Option<(u64, u64)> {
    use sysinfo::{DiskRefreshKind, Disks};
    let cwd = std::env::current_dir().ok()?;
    let disks = Disks::new_with_refreshed_list_specifics(DiskRefreshKind::nothing().with_storage());
    let disk = disks
        .list()
        .iter()
        .filter(|disk| cwd.starts_with(disk.mount_point()))
        .max_by_key(|disk| disk.mount_point().as_os_str().len())?;
    let total = disk.total_space();
    (total > 0).then_some((total.checked_sub(disk.available_space())?, total))
}
