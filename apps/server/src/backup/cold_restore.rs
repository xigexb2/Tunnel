//! 从可信 S3 归档离线导入同引擎空库，导入完成后保留受控恢复围栏。

pub(super) mod sql;

use super::{archive, catalog::Catalog, database, s3};
use crate::{DatabaseArgs, Driver};
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};
use tunnel_storage::{
    Backend,
    maintenance::{self, Endpoint},
};
use uuid::Uuid;
use zeroize::Zeroizing;

/// 只读 S3 归档冷恢复所需的连接与可信归档元数据。
#[derive(clap::Args)]
pub(crate) struct Args {
    #[command(flatten)]
    database: DatabaseArgs,
    /// 包含独立只读 S3 凭据的本地 JSON 文件。
    #[arg(long, value_name = "FILE")]
    s3_config: PathBuf,
    /// S3 桶内的完整 .tar.gz 对象键，含前缀。
    #[arg(long, value_name = "KEY")]
    object_key: String,
    /// 从独立可信来源取得的归档 SHA-256 十六进制摘要。
    #[arg(long, value_name = "HEX")]
    sha256: Option<String>,
    /// 从独立可信来源取得的压缩归档字节数。
    #[arg(long, value_name = "BYTES")]
    size: Option<u64>,
    /// 版本化存储中的明确对象版本，默认查询当前版本。
    #[arg(long)]
    version_id: Option<String>,
    /// 独立可写目录，容纳压缩归档和导入前的临时明文。
    #[arg(long, value_name = "DIR")]
    work_dir: PathBuf,
}

/// 校验完整归档，导入已锁定空库，并输出后续隔离恢复需要的编号。
pub(crate) async fn restore(args: Args) -> Result<()> {
    ensure!(args.size != Some(0), "归档大小无效");
    ensure!(
        args.sha256.as_ref().is_none_or(
            |digest| digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        ),
        "归档 SHA-256 摘要须为 64 位十六进制字符"
    );
    ensure!(
        args.version_id
            .as_ref()
            .is_none_or(|version| !version.is_empty()
                && version.len() <= 1024
                && !version.chars().any(char::is_control)),
        "S3 对象版本无效"
    );
    let digest = args.sha256.map(|digest| digest.to_ascii_lowercase());
    let target = Target::resolve(&args.database).await?;
    let work_dir = args.work_dir.canonicalize().context("打开冷恢复工作目录")?;
    if let Some(data) = &target.sqlite_dir {
        ensure!(
            !work_dir.starts_with(data),
            "冷恢复工作目录须位于 SQLite 数据目录之外"
        );
    }
    let work = Workspace::create(&work_dir)?;
    let source = work.0.join("source.tar.gz");
    let config = read_config(&args.s3_config)?;
    let size = s3::Store::new(&config)?
        .get_restore_object(
            &args.object_key,
            &source,
            args.size,
            args.version_id.as_deref(),
        )
        .await?;
    drop(config);

    // 校验压缩归档和格式登记后才取得目标库维护锁，长时间下载不阻塞目标。
    let (prepared, digest) = prepare(work.0.clone(), source, target.backend, size, digest).await?;
    let _gateway = if let Some(data) = &target.sqlite_dir {
        Some(tunnel_storage_sqlite::lock_gateway(data).await?)
    } else {
        None
    };
    target.prepare_sqlite_file()?;
    let mut maintenance = maintenance::exclusive(target.endpoint()).await?;
    maintenance
        .require_empty_for_cold_restore(target.backend)
        .await?;
    database::restore_empty(&args.database, target.sqlite_dir.as_deref(), &prepared).await?;

    // 旧目录可能携带源桶的删除凭据，冷恢复后从空归档目录和新配置开始。
    let catalog = Catalog::default().encode()?;
    let state = maintenance
        .finalize_cold_restore(target.backend, &catalog)
        .await?;
    let mut result = serde_json::to_value(state)?;
    result["archive_sha256"] = serde_json::Value::String(digest);
    result["archive_size"] = serde_json::Value::from(size);
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

async fn prepare(
    work: PathBuf,
    source: PathBuf,
    backend: Backend,
    size: u64,
    digest: Option<String>,
) -> Result<(PathBuf, String)> {
    tokio::task::spawn_blocking(move || {
        let engine = match backend {
            Backend::Sqlite => "sqlite",
            Backend::Postgres => "postgres",
            Backend::Mysql => "mysql",
        };
        let digest = archive::extract_cold(&source, &work, engine, size, digest.as_deref())?;
        let prepared = work.join("cold.sql");
        sql::prepare(&work.join(archive::DATABASE), &prepared, backend)?;
        Ok((prepared, digest))
    })
    .await?
}

fn read_config(path: &Path) -> Result<s3::Config> {
    const MAX_CONFIG_BYTES: u64 = 16 * 1024;
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "只读 S3 配置须为普通文件"
    );
    let mut file = fs::File::open(path)?.take(MAX_CONFIG_BYTES + 1);
    let mut bytes = Zeroizing::new(Vec::new());
    file.read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_CONFIG_BYTES,
        "只读 S3 配置超出大小限制"
    );
    serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("只读 S3 配置不是有效 JSON 或字段不匹配"))
}

struct Target {
    url: String,
    backend: Backend,
    sqlite_dir: Option<PathBuf>,
}

impl Target {
    async fn resolve(args: &DatabaseArgs) -> Result<Self> {
        let (url, backend, sqlite_dir) = match args.database {
            Driver::Sqlite => {
                let (url, path) = tunnel_storage_sqlite::location(&args.data.resolve()?).await?;
                (url, Backend::Sqlite, Some(path))
            }
            Driver::Postgres => (args.connection_url()?.to_owned(), Backend::Postgres, None),
            Driver::Mysql => (args.connection_url()?.to_owned(), Backend::Mysql, None),
        };
        Ok(Self {
            url,
            backend,
            sqlite_dir,
        })
    }

    fn prepare_sqlite_file(&self) -> Result<()> {
        let Some(directory) = &self.sqlite_dir else {
            return Ok(());
        };
        for name in ["state.db-shm", "state.db-wal", "state.db-journal"] {
            match fs::symlink_metadata(directory.join(name)) {
                Ok(info) => ensure!(info.is_file(), "SQLite 目标数据库及辅助文件须为普通文件"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("核对 SQLite 数据库目标"),
            }
        }
        let database = directory.join("state.db");
        match fs::symlink_metadata(&database) {
            Ok(info) => ensure!(info.is_file(), "SQLite 目标数据库须为普通文件"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                tunnel_pki::write_new(&database, &[]).context("创建私有的 SQLite 冷恢复数据库")?;
            }
            Err(error) => return Err(error).context("核对 SQLite 数据库目标"),
        }
        Ok(())
    }

    fn endpoint(&self) -> Endpoint<'_> {
        Endpoint {
            url: &self.url,
            backend: self.backend,
            sqlite_dir: self.sqlite_dir.as_deref(),
        }
    }
}

struct Workspace(PathBuf);

impl Workspace {
    fn create(parent: &Path) -> Result<Self> {
        let output = parent.join(format!("tunnel-cold-restore-{}", Uuid::new_v4()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&output)
                .context("创建冷恢复暂存目录")?;
        }
        #[cfg(not(unix))]
        fs::create_dir(&output).context("创建冷恢复暂存目录")?;
        Ok(Self(output))
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            tracing::warn!(%error, directory = %self.0.display(), "清理冷恢复暂存目录失败");
        }
    }
}
