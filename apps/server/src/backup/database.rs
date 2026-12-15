//! 调用数据库原生工具导出 SQL，并在维护窗口内恢复。

mod mysql;
mod postgres;
mod sqlite;

use anyhow::{Context, Result, ensure};
use percent_encoding::percent_decode_str;
use std::{
    env,
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    process::{Child, Command},
    time::timeout,
};
use url::Url;

use crate::{DatabaseArgs, Driver};

const TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// 调用相应数据库原生工具写入私有 SQL 快照。导出失败时回收临时明文
pub(super) async fn dump(args: &DatabaseArgs, path: &Path) -> Result<()> {
    let mut temporary = TemporaryFile::new(path)?;
    let output = temporary.file()?;
    match args.database {
        Driver::Sqlite => sqlite::dump(&args.data.resolve()?, output).await?,
        Driver::Postgres => postgres::dump(args.connection_url()?, output).await?,
        Driver::Mysql => mysql::dump(args.connection_url()?, output).await?,
    }
    temporary.verify()?;
    temporary.keep = true;
    Ok(())
}

/// 校验 SQL 输入并调用对应数据库导入路径，调用方须持有维护锁
pub(super) async fn restore(args: &DatabaseArgs, sql: &Path) -> Result<()> {
    ensure!(
        std::fs::symlink_metadata(sql)?.is_file() && std::fs::metadata(sql)?.len() > 0,
        "备份 SQL 为空或不是普通文件"
    );
    match args.database {
        Driver::Sqlite => sqlite::restore(&args.data.resolve()?, sql).await,
        Driver::Postgres => postgres::restore(args.connection_url()?, sql).await,
        Driver::Mysql => mysql::restore(args.connection_url()?, sql).await,
    }
}

/// 将已核对的冷恢复 SQL 导入空库，调用方保持独占维护权。
pub(super) async fn restore_empty(
    args: &DatabaseArgs,
    sqlite_dir: Option<&Path>,
    sql: &Path,
) -> Result<()> {
    match args.database {
        Driver::Sqlite => {
            sqlite::restore_empty(sqlite_dir.context("缺少已锁定的 SQLite 数据目录")?, sql).await
        }
        Driver::Postgres => postgres::restore_empty(args.connection_url()?, sql).await,
        Driver::Mysql => mysql::restore_empty(args.connection_url()?, sql).await,
    }
}

fn tool(name: &str) -> Command {
    let mut command = Command::new(name);
    command.env_clear();
    // 保留工具查找和运行库所需变量，隔离数据库连接参数与应用密钥。
    for key in [
        "PATH",
        "SystemRoot",
        "WINDIR",
        "TEMP",
        "TMP",
        "TMPDIR",
        "LD_LIBRARY_PATH",
    ] {
        if let Some(value) = env::var_os(key) {
            command.env(key, value);
        }
    }
    command
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

async fn run(command: &mut Command, action: &str) -> Result<()> {
    supervise(command, action, async |child| Ok(child.wait().await?)).await
}

/// 发生超时或管道错误时，先等待工具退出，再允许上层清理暂存文件或启动回滚。
async fn supervise(
    command: &mut Command,
    action: &str,
    operation: impl AsyncFnOnce(&mut Child) -> Result<ExitStatus>,
) -> Result<()> {
    let name = command
        .as_std()
        .get_program()
        .to_string_lossy()
        .into_owned();
    let mut child = command
        .spawn()
        .with_context(|| format!("无法运行数据库工具 {name}"))?;
    let outcome = timeout(TIMEOUT, operation(&mut child))
        .await
        .with_context(|| format!("{action}超时"))
        .flatten();
    let status = match outcome {
        Ok(status) => status,
        Err(error) => {
            if child.try_wait()?.is_none() {
                child
                    .kill()
                    .await
                    .with_context(|| format!("回收数据库工具 {name} 失败"))?;
            }
            return Err(error);
        }
    };
    ensure!(status.success(), "{action}失败，{name} 退出状态 {status}");
    Ok(())
}

async fn import_sql(
    command: &mut Command,
    prefix: &[u8],
    path: Option<&Path>,
    action: &str,
) -> Result<()> {
    let file = match path {
        Some(path) => Some(tokio::fs::File::open(path).await?),
        None => None,
    };
    command.stdin(Stdio::piped());
    supervise(command, action, async move |child| {
        let mut input = child.stdin.take().context("数据库工具没有标准输入")?;
        input.write_all(prefix).await?;
        if let Some(mut file) = file {
            tokio::io::copy(&mut file, &mut input).await?;
        }
        input.shutdown().await?;
        drop(input);
        Ok(child.wait().await?)
    })
    .await
}

fn parse_url(value: &str, schemes: &[&str]) -> Result<Url> {
    let url = Url::parse(value).context("数据库连接字符串无效")?;
    ensure!(schemes.contains(&url.scheme()), "数据库连接协议不匹配");
    Ok(url)
}

fn decoded(value: &str) -> Result<String> {
    let decoded = percent_decode_str(value)
        .decode_utf8()
        .context("数据库连接字段必须使用 UTF-8")?;
    ensure!(!decoded.contains('\0'), "数据库连接字段无效");
    Ok(decoded.into_owned())
}

struct TemporaryFile {
    path: PathBuf,
    keep: bool,
}

impl TemporaryFile {
    fn new(path: &Path) -> Result<Self> {
        tunnel_pki::write_new(path, &[]).context("创建临时数据库文件失败")?;
        Ok(Self {
            path: path.to_owned(),
            keep: false,
        })
    }

    fn file(&self) -> Result<File> {
        Ok(OpenOptions::new().write(true).open(&self.path)?)
    }

    fn verify(&self) -> Result<()> {
        let file = File::open(&self.path)?;
        ensure!(file.metadata()?.len() > 0, "数据库工具未输出备份内容");
        // Windows 的 FlushFileBuffers 要求文件句柄具备写权限。
        self.file()?.sync_all()?;
        Ok(())
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
