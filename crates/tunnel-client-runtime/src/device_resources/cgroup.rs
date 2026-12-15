//! Linux 容器按当前进程可见的资源组采样。CPU 与内存各自判断限额，未设置时保留主机视角。

use std::{
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
    time::Instant,
};
use tunnel_protocol::device_resources::{Deployment, Report, Scope};

pub(super) struct Sampler {
    deployment: Deployment,
    paths: Paths,
    previous: Option<(Instant, u64)>,
}

#[derive(Default)]
struct Paths {
    unified: Option<Group>,
    cpu: Option<Group>,
    cpuacct: Option<Group>,
    memory: Option<Group>,
    cpuset: Option<Group>,
}

struct Group {
    mount: PathBuf,
    current: PathBuf,
}

impl Group {
    /// 子组未必显式设置限额，继承上级时以可见层级内最紧的配额为准。
    fn levels(&self) -> impl Iterator<Item = &Path> {
        self.current
            .ancestors()
            .take_while(|p| p.starts_with(&self.mount))
            .take(64)
    }
}

impl Sampler {
    pub(super) fn warm() -> Self {
        let membership = read("/proc/self/cgroup", 64 * 1024);
        let mounts = read("/proc/self/mountinfo", 1024 * 1024);
        let container = [
            "/.dockerenv",
            "/run/.containerenv",
            "/run/systemd/container",
        ]
        .iter()
        .any(|name| Path::new(name).exists())
            || std::env::var_os("container").is_some_and(|value| !value.is_empty())
            || membership.as_deref().is_some_and(container_path)
            || mounts.as_deref().is_some_and(|lines| {
                lines.lines().any(|line| {
                    // 宿主机也会挂载容器的数据卷，只检查当前进程的资源组和容器主机名文件。
                    let mut fields = line.split_ascii_whitespace().skip(3);
                    let root = fields.next().unwrap_or_default();
                    let mount = fields.next().unwrap_or_default();
                    (mount.starts_with("/sys/fs/cgroup") || mount == "/etc/hostname")
                        && container_path(root)
                })
            });
        let deployment = if container {
            Deployment::Container
        } else if membership.is_some() {
            Deployment::Native
        } else {
            Deployment::Unknown
        };
        let paths = if container {
            Paths::locate(
                membership.as_deref().unwrap_or_default(),
                mounts.as_deref().unwrap_or_default(),
            )
        } else {
            Paths::default()
        };
        let previous = paths.cpu_time();
        Self {
            deployment,
            paths,
            previous,
        }
    }

    pub(super) fn apply(&mut self, mut report: Report) -> Report {
        report.deployment = self.deployment;
        let sample = self.paths.cpu_time();
        if let Some(cores) = self.paths.cores(report.cpu_cores)
            && let Some((now, nanos)) = sample
        {
            report.cpu_scope = Scope::Cgroup;
            report.cpu_cores = Some(cores);
            report.cpu_percent = self.previous.and_then(|(at, previous)| {
                let used = nanos.checked_sub(previous)? as f64;
                let elapsed = now.saturating_duration_since(at).as_nanos() as f64;
                (elapsed > 0.0)
                    .then(|| (used * 100.0 / elapsed / f64::from(cores)).clamp(0.0, 100.0) as f32)
            });
        }
        self.previous = sample;
        if let Some((used, limit)) = self.paths.memory() {
            report.memory_scope = Scope::Cgroup;
            report.memory_total_bytes = Some(limit);
            report.memory_used_bytes = Some(used.min(limit));
        }
        report
    }
}

fn container_path(path: &str) -> bool {
    [
        "/docker/",
        "/docker-",
        "/kubepods",
        "/libpod-",
        "/lxc/",
        "/cri-containerd-",
        "/crio-",
    ]
    .iter()
    .any(|marker| path.contains(marker))
}

impl Paths {
    fn locate(membership: &str, mounts: &str) -> Self {
        let mut paths = Self::default();
        for line in mounts.lines() {
            let Some((left, right)) = line.split_once(" - ") else {
                continue;
            };
            let mut filesystem = right.split_ascii_whitespace();
            let Some(kind @ ("cgroup" | "cgroup2")) = filesystem.next() else {
                continue;
            };
            let controllers = filesystem.nth(1).unwrap_or_default();
            let mut fields = left.split_ascii_whitespace().skip(3);
            let (Some(root), Some(mount)) = (fields.next(), fields.next()) else {
                continue;
            };
            for (name, slot) in [
                ("", &mut paths.unified),
                ("cpu", &mut paths.cpu),
                ("cpuacct", &mut paths.cpuacct),
                ("memory", &mut paths.memory),
                ("cpuset", &mut paths.cpuset),
            ] {
                if (kind == "cgroup2") != name.is_empty()
                    || (!name.is_empty()
                        && !controllers.split(',').any(|controller| controller == name))
                {
                    continue;
                }
                let Some(member) = member_path(membership, name) else {
                    continue;
                };
                // 容器私有命名空间中的成员路径可能已相对挂载根重写。
                let mount = PathBuf::from(mount.replace("\\040", " "));
                let path = member
                    .strip_prefix(root)
                    .or_else(|_| member.strip_prefix("/"));
                if let Ok(relative) = path
                    && relative
                        .components()
                        .all(|part| matches!(part, Component::Normal(_)))
                {
                    *slot = Some(Group {
                        current: mount.join(relative),
                        mount,
                    });
                }
            }
        }
        paths
    }

    /// v2 的 usage_usec 和 v1 的 cpuacct.usage 分别使用微秒与纳秒。
    fn cpu_time(&self) -> Option<(Instant, u64)> {
        let nanos = if let Some(group) = &self.cpuacct {
            number(&group.current, "cpuacct.usage")?
        } else {
            let stats = read(self.unified.as_ref()?.current.join("cpu.stat"), 4096)?;
            stats
                .lines()
                .find_map(|line| line.strip_prefix("usage_usec "))?
                .parse::<u64>()
                .ok()?
                .checked_mul(1000)?
        };
        Some((Instant::now(), nanos))
    }

    fn cores(&self, host: Option<f32>) -> Option<f32> {
        let quota = self
            .cpu
            .as_ref()
            .or(self.unified.as_ref())
            .and_then(|group| {
                group
                    .levels()
                    .filter_map(|dir| {
                        let (quota, period) = if self.cpu.is_some() {
                            (
                                number(dir, "cpu.cfs_quota_us")?,
                                number(dir, "cpu.cfs_period_us")?,
                            )
                        } else {
                            let max = read(dir.join("cpu.max"), 128)?;
                            let mut values = max.split_ascii_whitespace();
                            (
                                values.next()?.parse::<u64>().ok()?,
                                values.next()?.parse::<u64>().ok()?,
                            )
                        };
                        (quota > 0 && period > 0).then(|| quota as f32 / period as f32)
                    })
                    .reduce(f32::min)
            });
        let cpuset = self
            .cpuset
            .as_ref()
            .or(self.unified.as_ref())
            .and_then(|group| {
                [
                    "cpuset.cpus.effective",
                    "cpuset.effective_cpus",
                    "cpuset.cpus",
                ]
                .iter()
                .find_map(|file| cpu_count(&read(group.current.join(file), 65536)?))
            })
            .filter(|count| host.is_some_and(|total| *count < total));
        let cores = quota.into_iter().chain(cpuset).reduce(f32::min)?;
        let cores = cores.min(host.unwrap_or(cores));
        (cores > 0.0 && cores <= 65536.0).then_some(cores)
    }

    fn memory(&self) -> Option<(u64, u64)> {
        let (group, limit, usage) = match &self.memory {
            Some(group) => (group, "memory.limit_in_bytes", "memory.usage_in_bytes"),
            None => (self.unified.as_ref()?, "memory.max", "memory.current"),
        };
        // v1 无限制时内核返回接近 LONG_MAX 的页对齐值，v2 则返回 max。
        let total = group
            .levels()
            .filter_map(|dir| number(dir, limit))
            .filter(|value| (1..(1_u64 << 60)).contains(value))
            .min()?;
        Some((number(&group.current, usage)?, total))
    }
}

fn member_path<'a>(lines: &'a str, name: &str) -> Option<&'a Path> {
    lines.lines().find_map(|line| {
        let mut fields = line.splitn(3, ':');
        let controllers = fields.nth(1)?;
        let member = fields.next()?;
        controllers
            .split(',')
            .any(|controller| controller == name)
            .then(|| Path::new(member))
    })
}

fn cpu_count(list: &str) -> Option<f32> {
    let mut count = 0u32;
    for item in list.trim().split(',') {
        let (first, last) = item.split_once('-').unwrap_or((item, item));
        let size = last
            .parse::<u32>()
            .ok()?
            .checked_sub(first.parse().ok()?)?
            .checked_add(1)?;
        count = count.checked_add(size)?;
    }
    Some(count as f32)
}

fn number(dir: &Path, name: &str) -> Option<u64> {
    read(dir.join(name), 128)?.trim().parse().ok()
}

fn read(name: impl AsRef<Path>, limit: u64) -> Option<String> {
    let mut text = String::new();
    fs::File::open(name)
        .ok()?
        .take(limit + 1)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() as u64 <= limit).then_some(text)
}
