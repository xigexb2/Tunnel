#![forbid(unsafe_code)]

mod admin_cli;
mod config;
mod database_maintenance;
mod metrics;
mod run;
mod ssh_gateway;
mod transfer;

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
    /// 服务端启动配置文件，默认读取当前目录的 server.yml。
    #[arg(long)]
    config: Option<PathBuf>,
    #[command(flatten)]
    log: LogArgs,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 使用部署方已有的离线根 CA 签发在线中间 CA
    InitPki {
        #[arg(long)]
        pki: PathBuf,
        #[arg(long)]
        offline_root: PathBuf,
    },
    /// 在离线环境下用独立报名根签发短期客户端证书
    IssueEnrollmentCertificate {
        #[arg(long)]
        offline_root: PathBuf,
        #[arg(long)]
        csr: PathBuf,
        #[arg(long)]
        output: PathBuf,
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
    /// 在停写窗口把业务数据迁移到不同的数据库引擎
    MigrateDatabase(transfer::Args),
    /// 仅读取数据库版本、结构和恢复点状态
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
    let (log_name, long_running) = match &command {
        Command::Run(_) => ("server.log", true),
        Command::ServeSshGateway(_) => ("ssh-gateway.log", true),
        _ => ("server.log", false),
    };
    let log = log.init(log_name, long_running)?;
    let command = match command {
        Command::Run(args) => return log.finish(run::supervise(*args)),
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
        Command::InitPki { pki, offline_root } => {
            pki::issue_successor(&offline_root, &pki)?;
            Ok(())
        }
        Command::IssueEnrollmentCertificate {
            offline_root,
            csr,
            output,
        } => pki::issue_enrollment_certificate(&offline_root, &csr, &output),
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
        Command::MigrateDatabase(args) => transfer::run(args).await,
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
struct DatabaseArgs {
    #[arg(long, value_enum, default_value = "sqlite")]
    database: Driver,
    #[arg(long, default_value = "data")]
    data: PathBuf,
}

impl DatabaseArgs {
    fn connection_url() -> Result<String> {
        match std::env::var("TUNNEL_DATABASE_URL") {
            Err(std::env::VarError::NotPresent) => std::env::var("XIGEXB_DATABASE_URL"),
            result => result,
        }
        .context("请通过 TUNNEL_DATABASE_URL 配置数据库连接字符串")
    }

    async fn open(&self) -> Result<Database> {
        match self.database {
            Driver::Sqlite => tunnel_storage_sqlite::open(&self.data).await,
            Driver::Postgres => {
                let url = Self::connection_url()?;
                tunnel_storage_postgres::open(&url).await
            }
            Driver::Mysql => {
                let url = Self::connection_url()?;
                tunnel_storage_mysql::open(&url).await
            }
        }
    }
}
