//! SQLite 导出读取一致事务，恢复验证完成后再替换当前文件。

use super::{TIMEOUT, TemporaryFile, run, tool};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};
use tokio::{process::Command, time::timeout};

const FORMAT: &str = "SELECT signature FROM tunnel_schema WHERE id=1 AND ready=1;";

pub(super) async fn dump(data: &Path, output: File) -> Result<()> {
    let path = database(data)?;
    let mut command = sqlite(&path)?;
    command.arg("-readonly").arg(".dump").stdout(output);
    run(&mut command, "导出 SQLite 数据库").await
}

pub(super) async fn restore(data: &Path, sql: &Path) -> Result<()> {
    let path = database(data)?;
    let dir = path.parent().context("缺少 SQLite 数据目录")?;
    let _locks = restore_locks(dir)?;
    let expected = read_value(&path, FORMAT).await?;
    ensure!(!expected.is_empty(), "SQLite 当前数据库未完成初始化");

    let pending = dir.join(format!(".restore-{}.db", tunnel_pki::random_secret()));
    let staged = TemporaryFile::new(&pending)?;
    let mut command = sqlite(&pending)?;
    command.stdin(File::open(sql)?);
    run(&mut command, "导入 SQLite 暂存数据库").await?;
    ensure!(
        read_value(&pending, "PRAGMA quick_check; PRAGMA foreign_key_check;").await? == "ok",
        "SQLite 备份完整性检查失败"
    );
    ensure!(
        read_value(&pending, FORMAT).await? == expected,
        "SQLite 备份格式与当前数据库不匹配"
    );
    staged.verify()?;
    clear_sidecars(&path).await?;
    fs::rename(&pending, &path).context("原子发布 SQLite 恢复文件失败")?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn database(data: &Path) -> Result<PathBuf> {
    let path = data.canonicalize()?.join("state.db");
    ensure!(
        fs::symlink_metadata(&path)?.is_file(),
        "找不到 SQLite 主数据库文件"
    );
    Ok(path)
}

fn sqlite(path: &Path) -> Result<Command> {
    let directory = path.parent().context("缺少 SQLite 数据目录")?;
    let name = path.file_name().context("缺少 SQLite 文件名")?;
    let mut command = tool("sqlite3");
    command
        .current_dir(directory)
        .args(["-batch", "-bail", "-safe", "-init"])
        .arg(if cfg!(windows) { "NUL" } else { "/dev/null" })
        .args(["-cmd", ".timeout 5000"])
        // 路径由操作系统设置，避免旧 Windows 工具错误解释非 ASCII 参数。
        .arg(name);
    Ok(command)
}

async fn read_value(path: &Path, sql: &str) -> Result<String> {
    let mut command = sqlite(path)?;
    command.arg("-readonly").arg(sql);
    run_value(&mut command).await
}

async fn run_value(command: &mut Command) -> Result<String> {
    let output = timeout(TIMEOUT, command.output())
        .await
        .context("SQLite 验证命令超时")?
        .context("无法执行 SQLite 验证命令")?;
    ensure!(output.status.success(), "SQLite 数据库验证失败");
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

async fn clear_sidecars(path: &Path) -> Result<()> {
    // 切换日志模式使 SQLite 自己检查点并清除旧 WAL，避免新主文件读取旧页。
    let mut command = sqlite(path)?;
    command.arg("PRAGMA journal_mode=DELETE;");
    ensure!(
        run_value(&mut command).await? == "delete",
        "SQLite 原数据库仍被其他会话使用"
    );
    Ok(())
}

fn restore_locks(dir: &Path) -> Result<[File; 3]> {
    let lock = |name: &str| -> Result<File> {
        let guard = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .read(true)
            .open(dir.join(name))?;
        guard
            .try_lock()
            .map_err(std::io::Error::from)
            .context("必须在 SQLite 网关退出后恢复数据库")?;
        Ok(guard)
    };
    Ok([
        lock("state.db.gateway.lock")?,
        lock("state.db.upgrade.lock")?,
        lock("state.db.runtime.lock")?,
    ])
}
