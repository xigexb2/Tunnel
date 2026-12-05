//! 在数据与日志各自的文件系统内恢复目录，并记录可重放的替换步骤。

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

use crate::secret_storage::{
    create_private_directory, ensure_private_directory, exists, sync_directory,
};

mod entries;

use entries::{move_entries, remove_file_if_present, remove_slot};

const SLOT_PREFIX: &str = ".tunnel-restore-";
const PLAN: &str = "files.json";
const READY: &str = "files-ready";
const MOVED: &str = "files-originals-moved";
const APPLIED: &str = "files-applied";
const REVERTING: &str = "files-reverting";
const RECAPTURED: &str = "files-incoming-recaptured";
const REVERTED: &str = "files-reverted";
const FINISHED: &str = "files-finished";

/// 标记当前目录下不参与文件替换的暂存槽、日志锁和 SQLite 文件
pub(super) fn reserved_entry(name: &str, logs: bool) -> bool {
    let name = name.to_ascii_lowercase();
    name.starts_with(SLOT_PREFIX)
        || if logs {
            matches!(
                name.as_str(),
                "server.log.lock" | "client.log.lock" | "ssh-gateway.log.lock"
            )
        } else {
            name == "state.db" || name.starts_with("state.db-") || name.starts_with("state.db.")
        }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    token: String,
    roots: [RootPlan; 2],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RootPlan {
    path: PathBuf,
    original: Vec<String>,
    incoming: Vec<String>,
}

/// 数据和日志两侧可恢复的文件替换计划，包含暂存路径和旧文件位置
pub(super) struct Files {
    stage: PathBuf,
    plan: Plan,
}

impl Files {
    /// 在修改现场目录前准备两侧暂存内容，并持久化文件替换计划
    pub(super) fn prepare(
        data: &Path,
        logs: &Path,
        backup_root: &Path,
        stage: &Path,
    ) -> Result<Self> {
        let (stage, roots, stores) = layout(data, logs, backup_root, stage)?;
        let path = stage.join(PLAN);
        let files = if exists(&path)? {
            Self::load(stage, roots, &stores)?
        } else {
            let plan = Plan {
                token: tunnel_pki::random_secret(),
                roots: [
                    root_plan(&roots[0], &stage.join("data"), stores[0].as_deref(), false)?,
                    root_plan(&roots[1], &stage.join("logs"), stores[1].as_deref(), true)?,
                ],
            };
            let pending = stage.join(".files.json.tmp");
            remove_file_if_present(&pending)?;
            tunnel_pki::write_new(&pending, &serde_json::to_vec(&plan)?)?;
            fs::rename(&pending, &path)?;
            sync_directory(&stage)?;
            Self { stage, plan }
        };
        if !files.has(READY)? && !files.has(FINISHED)? {
            files.stage_entries()?;
            files.mark(READY)?;
        }
        Ok(files)
    }

    /// 从已持久化的计划恢复两侧路径，供崩溃后继续收尾或回滚
    pub(super) fn resume(
        data: &Path,
        logs: &Path,
        backup_root: &Path,
        stage: &Path,
    ) -> Result<Self> {
        let (stage, roots, stores) = layout(data, logs, backup_root, stage)?;
        Self::load(stage, roots, &stores)
    }

    fn load(stage: PathBuf, roots: [PathBuf; 2], stores: &[Option<String>; 2]) -> Result<Self> {
        let path = stage.join(PLAN);
        ensure!(
            fs::symlink_metadata(&path)?.is_file(),
            "恢复清单必须是普通文件"
        );
        let plan: Plan = serde_json::from_reader(fs::File::open(path)?)?;
        ensure!(
            tunnel_protocol::valid_private_secret(&plan.token),
            "恢复清单标识无效"
        );
        for (index, root) in plan.roots.iter().enumerate() {
            ensure!(root.path == roots[index], "当前恢复目录与恢复清单不一致");
            for names in [&root.original, &root.incoming] {
                ensure!(
                    names.windows(2).all(|pair| pair[0] < pair[1]),
                    "恢复清单含重复条目"
                );
                for name in names {
                    validate_name(name, stores[index].as_deref(), index == 1)?;
                }
            }
        }
        Ok(Self { stage, plan })
    }

    fn stage_entries(&self) -> Result<()> {
        for (index, root) in self.plan.roots.iter().enumerate() {
            let slot = self.slot(root);
            remove_slot(&slot)?;
            create_private_directory(&slot)?;
            create_private_directory(&slot.join("original"))?;
            let incoming = slot.join("incoming");
            create_private_directory(&incoming)?;
            entries::copy_staged(
                &self.stage.join(["data", "logs"][index]),
                &incoming,
                &root.incoming,
            )?;
            sync_directory(&incoming)?;
            sync_directory(&slot)?;
            sync_directory(&root.path)?;
        }
        Ok(())
    }

    /// 逐侧移动旧内容并发布快照；中途失败由持久化计划驱动回滚
    pub(super) fn apply(&self) -> Result<()> {
        ensure!(
            self.has(READY)? && !self.has(REVERTING)? && !self.has(FINISHED)?,
            "文件恢复事务不能应用"
        );
        if !self.has(MOVED)? {
            for root in &self.plan.roots {
                let from = &root.path;
                let to = self.checked_slot(root)?.join("original");
                move_entries(from, &to, &root.original)?;
            }
            // 两个卷都移出原始内容后，才允许将副本装入任何一个卷。
            self.mark(MOVED)?;
        }
        for root in &self.plan.roots {
            let from = self.checked_slot(root)?.join("incoming");
            move_entries(&from, &root.path, &root.incoming)?;
        }
        self.mark(APPLIED)
    }

    /// 根据进度回退两侧变更，允许异常重启后再次执行
    pub(super) fn rollback(&self) -> Result<()> {
        if self.has(REVERTED)? {
            return Ok(());
        }
        ensure!(!self.has(FINISHED)?, "文件恢复事务已结束");
        self.mark(REVERTING)?;
        if !self.has(READY)? {
            return self.mark(REVERTED);
        }
        if self.has(MOVED)? && !self.has(RECAPTURED)? {
            for root in &self.plan.roots {
                let incoming = self.checked_slot(root)?.join("incoming");
                move_entries(&root.path, &incoming, &root.incoming)?;
            }
            self.mark(RECAPTURED)?;
        }
        for root in &self.plan.roots {
            let from = self.checked_slot(root)?.join("original");
            move_entries(&from, &root.path, &root.original)?;
        }
        self.mark(REVERTED)
    }

    /// 已确认完成或回滚后，释放此次恢复使用的暂存目录
    pub(super) fn finish(&self) -> Result<()> {
        ensure!(
            self.has(REVERTED)? || (self.has(APPLIED)? && !self.has(REVERTING)?),
            "只能清理已完成或已回滚的文件恢复"
        );
        // 先记录回收阶段，进程中断后可重新清理其中一个已经删除的卷。
        self.mark(FINISHED)?;
        for root in &self.plan.roots {
            remove_slot(&self.slot(root))?;
            sync_directory(&root.path)?;
        }
        Ok(())
    }

    fn slot(&self, root: &RootPlan) -> PathBuf {
        root.path.join(format!("{SLOT_PREFIX}{}", self.plan.token))
    }

    fn checked_slot(&self, root: &RootPlan) -> Result<PathBuf> {
        let slot = self.slot(root);
        for directory in [&slot, &slot.join("incoming"), &slot.join("original")] {
            ensure_private_directory(directory).context("文件恢复暂存目录异常")?;
        }
        Ok(slot)
    }

    fn has(&self, name: &str) -> Result<bool> {
        exists(&self.stage.join(name))
    }

    fn mark(&self, name: &str) -> Result<()> {
        let path = self.stage.join(name);
        if !exists(&path)? {
            tunnel_pki::write_new(&path, &[])?;
        }
        sync_directory(&self.stage)
    }
}

type Layout = (PathBuf, [PathBuf; 2], [Option<String>; 2]);

fn layout(data: &Path, logs: &Path, backup: &Path, stage: &Path) -> Result<Layout> {
    let data = canonical_directory(data)?;
    let logs = canonical_directory(logs)?;
    let stage = canonical_directory(stage)?;
    let backup = canonical_directory(backup)?;
    ensure!(
        !data.starts_with(&logs) && !logs.starts_with(&data),
        "数据和日志目录必须相互独立"
    );
    ensure!(
        stage != backup && stage.starts_with(&backup),
        "恢复暂存目录必须位于备份目录内"
    );
    let roots = [data, logs];
    let mut stores = [None, None];
    for (index, root) in roots.iter().enumerate() {
        ensure!(!root.starts_with(&backup), "备份目录不能包含数据或日志目录");
        if let Ok(relative) = backup.strip_prefix(root) {
            ensure!(
                relative.components().count() == 1,
                "备份目录只能位于恢复目标的直接子目录"
            );
            stores[index] = Some(
                relative
                    .to_str()
                    .context("备份目录名必须是 UTF-8")?
                    .to_owned(),
            );
        }
    }
    Ok((stage, roots, stores))
}

fn canonical_directory(path: &Path) -> Result<PathBuf> {
    ensure!(
        fs::symlink_metadata(path)?.is_dir(),
        "备份及恢复路径必须是普通目录"
    );
    Ok(fs::canonicalize(path)?)
}

fn root_plan(path: &Path, source: &Path, store: Option<&str>, logs: bool) -> Result<RootPlan> {
    let read_names = |directory: &Path, staged: bool| -> Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(directory)? {
            let name = entry?
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("恢复条目名必须是 UTF-8"))?;
            if is_reserved(&name, store, logs) && !staged {
                continue;
            }
            validate_name(&name, store, logs)?;
            names.push(name);
        }
        names.sort_unstable();
        Ok(names)
    };
    canonical_directory(source)?;
    Ok(RootPlan {
        path: path.to_owned(),
        original: read_names(path, false)?,
        incoming: read_names(source, true)?,
    })
}

fn is_reserved(name: &str, store: Option<&str>, logs: bool) -> bool {
    reserved_entry(name, logs)
        || store.is_some_and(|store| {
            name == store || (cfg!(windows) && name.eq_ignore_ascii_case(store))
        })
}

fn validate_name(name: &str, store: Option<&str>, logs: bool) -> Result<()> {
    let mut components = Path::new(name).components();
    ensure!(
        matches!(components.next(), Some(Component::Normal(part)) if part == name)
            && components.next().is_none()
            && !name.contains(['/', '\\', ':'])
            && !name.ends_with(['.', ' '])
            && !is_reserved(name, store, logs),
        "恢复清单包含保留或无效条目 {name}"
    );
    Ok(())
}
