//! SQLite 导出一致逻辑快照，并用备份 API 将已验证的暂存库覆盖到主库。

use super::{TIMEOUT, TemporaryFile, import_sql, run, tool};
use anyhow::{Context, Result, ensure};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
};
use tokio::{process::Command, time::timeout};

const FORMAT: &str = "SELECT signature FROM tunnel_schema WHERE id=1 AND ready=1;";

/// 以只读命令导出 SQLite 主库的逻辑快照
pub(super) async fn dump(data: &Path, output: File) -> Result<()> {
    let path = database(data)?;
    let mut command = sqlite_shell(&path, true, true)?;
    // 固定同一 WAL 读取事务，确保逐表导出共享同一个逻辑时点。
    command.args(["BEGIN;", ".dump", "COMMIT;"]).stdout(output);
    run(&mut command, "导出 SQLite 数据库").await
}

/// 先在备份目录验证快照，再用 SQLite 自身事务覆盖主库，支持独立挂载的目录
pub(super) async fn restore(data: &Path, sql: &Path) -> Result<()> {
    let path = database(data)?;
    let expected = read_value(&path, FORMAT).await?;
    ensure!(!expected.is_empty(), "SQLite 当前数据库未完成初始化");

    // 暂存库随恢复阶段回收，硬中断时也不会被下一次备份归档。
    let staging = sql
        .parent()
        .context("缺少 SQLite 恢复暂存目录")?
        .canonicalize()?;
    let pending = staging.join(format!(".restore-{}.db", tunnel_pki::random_secret()));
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
    clear_sidecars(&pending).await?;
    staged.verify()?;
    clear_sidecars(&path).await?;
    let pending = pending.to_str().context("SQLite 恢复路径必须为 UTF-8")?;
    #[cfg(windows)]
    let pending = pending.strip_prefix(r"\\?\").unwrap_or(pending);
    ensure!(!pending.contains(['\r', '\n']), "SQLite 恢复路径含换行符");
    let pending = pending.replace('\\', "\\\\").replace('"', "\\\"");
    // 非安全模式只执行这里构造的固定命令，归档 SQL 始终在安全模式的暂存库中运行。
    let mut command = sqlite_shell(&path, false, false)?;
    // Windows 上部分 SQLite 工具按本地代码页解析参数，UTF-8 标准输入保留原始路径。
    let script = format!(".restore \"{pending}\"\n");
    import_sql(
        &mut command,
        script.as_bytes(),
        None,
        "覆盖 SQLite 主数据库",
    )
    .await?;
    fs::OpenOptions::new().write(true).open(&path)?.sync_all()?;
    Ok(())
}

pub(super) async fn restore_empty(data: &Path, sql: &Path) -> Result<()> {
    let primary = data.join("state.db");
    let mut command = sqlite(&primary)?;
    command.stdin(File::open(sql)?);
    run(&mut command, "冷恢复 SQLite 数据库").await?;
    ensure!(
        read_value(&primary, "PRAGMA quick_check; PRAGMA foreign_key_check;").await? == "ok",
        "SQLite 备份完整性检查失败"
    );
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
    sqlite_shell(path, true, false)
}

fn sqlite_shell(path: &Path, safe: bool, query_only: bool) -> Result<Command> {
    let directory = path.parent().context("缺少 SQLite 数据目录")?;
    let name = path.file_name().context("缺少 SQLite 文件名")?;
    let mut command = tool("sqlite3");
    command.current_dir(directory).args(["-batch", "-bail"]);
    if safe {
        command.arg("-safe");
    }
    command
        .arg("-init")
        .arg(if cfg!(windows) { "NUL" } else { "/dev/null" })
        .args(["-cmd", ".timeout 5000"]);
    // 路径由操作系统设置，避免旧 Windows 工具错误解释非 ASCII 参数。
    if query_only {
        let name = name.to_str().context("SQLite 文件名必须为 UTF-8")?;
        let name = utf8_percent_encode(name, NON_ALPHANUMERIC);
        // 已关闭的 WAL 库可能需要重建辅助文件。mode=rw 禁止新建主库，query_only 禁止 SQL 写入。
        command
            .arg(format!("file:{name}?mode=rw"))
            .arg("PRAGMA query_only=ON;");
    } else {
        command.arg(name);
    }
    Ok(command)
}

async fn read_value(path: &Path, sql: &str) -> Result<String> {
    let mut command = sqlite_shell(path, true, true)?;
    command.arg(sql);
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
