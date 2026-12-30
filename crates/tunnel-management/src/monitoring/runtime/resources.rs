//! 采样主机和当前网关进程资源，文件与系统调用在阻塞线程执行。

use serde::Serialize;
use sysinfo::{MemoryRefreshKind, Pid, ProcessRefreshKind, ProcessesToUpdate, System};

#[derive(Clone, Default, Serialize)]
pub(super) struct Resources {
    cpu_percent: Option<f32>,
    memory_used_bytes: Option<u64>,
    memory_total_bytes: Option<u64>,
    process_cpu_percent: Option<f32>,
    process_memory_bytes: Option<u64>,
}

#[derive(Default)]
pub(super) struct Sampler {
    system: Option<System>,
    warmed: bool,
}

impl Sampler {
    pub(super) fn sample(&mut self) -> Resources {
        let system = match &mut self.system {
            Some(system) => system,
            None => match System::new() {
                Ok(system) => self.system.insert(system),
                Err(_) => return Resources::default(),
            },
        };
        system.refresh_cpu_usage();
        system.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());

        let pid = Pid::from_u32(std::process::id());
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            true,
            ProcessRefreshKind::nothing()
                .with_cpu()
                .with_memory()
                .without_tasks(),
        );

        let ready = self.warmed;
        self.warmed = true;
        let cores = system.cpus().len();
        let total_memory = system.total_memory();
        let process = system.process(pid);
        Resources {
            cpu_percent: (ready && cores != 0).then(|| system.global_cpu_usage()),
            memory_used_bytes: (total_memory != 0).then(|| system.used_memory()),
            memory_total_bytes: (total_memory != 0).then_some(total_memory),
            // 归一化到整机逻辑处理器总容量，与主机 CPU 指标使用同一百分比尺度。
            process_cpu_percent: process
                .filter(|_| ready && cores != 0)
                .map(|process| (process.cpu_usage() / cores as f32).clamp(0.0, 100.0)),
            process_memory_bytes: process.map(|process| process.memory()),
        }
    }
}
