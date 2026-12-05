#![forbid(unsafe_code)]

mod acme;
mod admin_cli;
mod backup;
mod config;
mod database_maintenance;
mod device_key_secret;
mod metrics;
mod run;
mod secret_storage;
mod ssh_gateway;

mod console_assets {
    include!(concat!(env!("OUT_DIR"), "/console_assets.rs"));
}

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use run::RunArgs;
use std::{
    io::{self, Write},
    path::PathBuf,
};
use tunnel_logging::LogArgs;
use tunnel_management as admin;
use tunnel_pki as pki;
use tunnel_storage::Database;

#[derive(Parser)]
#[command(about = "xigexb-tunnel 服务端")]
struct Cli {
    /// 服务端启动配置文件，优先读取当前目录的 app.yml，其次读取 server.yml。
    #[arg(long)]
    config: Option<PathBuf>,
    #[command(flatten)]
    log: LogArgs,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 在离线目录生成 ML-DSA-65 根证书和私钥
    InitPkiRoot {
        #[arg(long)]
        output: PathBuf,
    },
    /// 使用部署方已有的离线根 CA 签发在线中间 CA
    InitPki {
        #[arg(long)]
        pki: PathBuf,
        #[arg(long)]
        offline_root: PathBuf,
    },
    /// 在离线环境下签发接续的在线中间 CA
    IssuePkiSuccessor {
        #[arg(long)]
        offline_root: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// 在新目录准备单机 CA 和根证书切换材料
    StagePki {
        #[arg(long, value_enum)]
        phase: PkiPhase,
        #[arg(long)]
        current: PathBuf,
        #[arg(long)]
        successor: Option<PathBuf>,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
    },
    /// 分批重加密通知渠道并预检旧包装密钥是否可撤下
    RewrapNotificationKeys {
        #[command(flatten)]
        database: DatabaseArgs,
        #[arg(long)]
        keyring: PathBuf,
        #[arg(long)]
        after_id: Option<String>,
        #[arg(long, default_value_t = 64, value_parser = clap::value_parser!(i64).range(1..=128))]
        limit: i64,
        #[arg(long)]
        verify_only: bool,
    },
    /// 通过交互输入初始化本机管理员
    InitAdmin {
        #[command(flatten)]
        database: DatabaseArgs,
        #[arg(long)]
        password_file: Option<PathBuf>,
    },
    /// 启动服务端和本机管理后台
    Run(Box<RunArgs>),
    /// 使用项目服务凭据操作本机管理接口
    Admin(admin_cli::Args),
    /// 输出管理 API 的 OpenAPI JSON 文档
    ExportOpenapi,
    /// 启动只接受授权反向 TCP 转发的 SSH 网关
    ServeSshGateway(ssh_gateway::SshGatewayArgs),
    /// 仅读取当前数据库格式和恢复点状态
    InspectDatabase(DatabaseArgs),
    /// 在停机窗口生成 SQLite 数据库快照
    BackupSqlite(database_maintenance::BackupArgs),
    /// 在隔离恢复环境中核对设备身份并解除运行围栏
    SecureRecovery(database_maintenance::RecoveryArgs),
}

#[derive(Clone, ValueEnum)]
enum PkiPhase {
    Trust,
    Activate,
    Retire,
}

fn main() -> Result<()> {
    let Cli { log, command, .. } = config::parse()?;
    if matches!(&command, Command::ExportOpenapi) {
        return export_openapi();
    }
    let (log_name, default_log_path) = match &command {
        Command::Run(args) => (
            "server.log",
            Some(tunnel_config::default_log_path(&args.data_path()?)),
        ),
        Command::ServeSshGateway(args) => (
            "ssh-gateway.log",
            Some(tunnel_config::default_log_path(&args.data_path()?)),
        ),
        _ => ("server.log", None),
    };
    let resolved_log_path = default_log_path
        .as_deref()
        .map(|default| log.path(default).to_owned());
    let paused = match &command {
        Command::Run(args) => backup::has_restore_stage(&args.data_path()?)?,
        _ => false,
    };
    let log = log.init_with_file_paused(
        log_name,
        default_log_path.is_some(),
        default_log_path.as_deref(),
        paused,
    )?;
    let command = match command {
        Command::Run(args) => {
            let path = resolved_log_path.context("解析服务端日志目录")?;
            let result = run::supervise(*args, &path, &log);
            return log.finish(result);
        }
        other => other,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("启动服务运行时失败")?;
    let result = runtime.block_on(execute(command));
    drop(runtime);
    log.finish(result)
}

fn export_openapi() -> Result<()> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &admin::openapi_document())?;
    writeln!(stdout)?;
    Ok(())
}

async fn execute(command: Command) -> Result<()> {
    match command {
        Command::ExportOpenapi => export_openapi(),
        Command::InitPkiRoot { output } => {
            let fingerprint = pki::generate_root(&output)?;
            println!("离线根 CA 指纹 [{fingerprint}]");
            Ok(())
        }
        Command::InitPki { pki, offline_root } => {
            pki::issue_successor(&offline_root, &pki)?;
            Ok(())
        }
        Command::IssuePkiSuccessor {
            offline_root,
            output,
        } => {
            let prepared = pki::issue_successor(&offline_root, &output)?;
            println!(
                "后继中间 CA [{}]，签发根 [{}]",
                prepared.issuer, prepared.signing_root
            );
            Ok(())
        }
        Command::StagePki {
            phase,
            current,
            successor,
            output,
            host,
        } => {
            let stage = match phase {
                PkiPhase::Trust => pki::TrustStage::Trust,
                PkiPhase::Activate => pki::TrustStage::Activate,
                PkiPhase::Retire => pki::TrustStage::Retire,
            };
            let prepared =
                pki::prepare_trust_stage(&current, successor.as_deref(), &output, &host, stage)?;
            println!(
                "预检通过。签发 CA [{}]，签发根 [{}]，信任根 [{}]",
                prepared.issuer,
                prepared.signing_root,
                prepared.trusted_roots.join(", ")
            );
            Ok(())
        }
        Command::RewrapNotificationKeys {
            database,
            keyring,
            after_id,
            limit,
            verify_only,
        } => {
            let cipher = tunnel_storage::notifications::NotificationCipher::from_keyring(&keyring)?;
            let result = database
                .open()
                .await?
                .rewrap_notification_keys(&cipher, after_id.as_deref(), limit, verify_only)
                .await?;
            println!(
                "当前密钥 [{}]，扫描 [{}]，更新 [{}]，冲突 [{}]，后续游标 [{}]",
                result.active_key_id,
                result.scanned,
                result.updated,
                result.conflicts,
                result.next_after_id.as_deref().unwrap_or("无")
            );
            Ok(())
        }
        Command::InitAdmin {
            database,
            password_file,
        } => {
            let password = match password_file {
                Some(path) => std::fs::read_to_string(path)?
                    .trim_end_matches(['\n', '\r'])
                    .to_owned(),
                None => {
                    let password = rpassword::prompt_password("管理员密码：")?;
                    let confirm = rpassword::prompt_password("再次输入密码：")?;
                    ensure!(password == confirm, "两次输入的密码不一致");
                    password
                }
            };
            let hash = admin::hash(&password)?;
            let db = database.open().await?;
            db.init_password(&hash)
                .await
                .context("管理员已存在或初始化失败")?;
            Ok(())
        }
        Command::Run(_) => unreachable!("运行命令由生命周期监督器处理"),
        Command::Admin(args) => admin_cli::execute(args).await,
        Command::ServeSshGateway(args) => ssh_gateway::serve(args).await,
        Command::InspectDatabase(args) => database_maintenance::inspect(args).await,
        Command::BackupSqlite(args) => database_maintenance::backup(args).await,
        Command::SecureRecovery(args) => database_maintenance::recover(args).await,
    }
}

#[derive(Clone, ValueEnum)]
enum Driver {
    Sqlite,
    Postgres,
    Mysql,
}

#[derive(Args, Clone)]
struct DataPath {
    /// 数据目录，默认使用可执行文件同级的 data
    #[arg(long, env = "TUNNEL_DATA_PATH", value_name = "DIR")]
    data_path: Option<PathBuf>,
}

impl DataPath {
    fn resolve(&self) -> Result<PathBuf> {
        match &self.data_path {
            Some(path) => Ok(path.clone()),
            None => tunnel_config::default_data_path().context("定位默认数据目录"),
        }
    }
}

#[derive(Args, Clone)]
struct DatabaseArgs {
    #[arg(long, value_enum, default_value = "sqlite")]
    database: Driver,
    #[command(flatten)]
    data: DataPath,
    /// MySQL 或 PostgreSQL 的连接字符串。
    #[arg(long, env = "TUNNEL_DATABASE_URL", hide_env_values = true)]
    database_url: Option<String>,
}

impl DatabaseArgs {
    fn connection_url(&self) -> Result<&str> {
        self.database_url
            .as_deref()
            .context("请设置数据库连接字符串")
    }

    async fn open(&self) -> Result<Database> {
        match self.database {
            Driver::Sqlite => tunnel_storage_sqlite::open(&self.data.resolve()?).await,
            Driver::Postgres => tunnel_storage_postgres::open(self.connection_url()?).await,
            Driver::Mysql => tunnel_storage_mysql::open(self.connection_url()?).await,
        }
    }
}
