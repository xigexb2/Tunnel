//! 安全恢复仅通过本地命令访问，邀请明文写入调用方指定的新文件。

use super::Location;
use crate::DatabaseArgs;
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use serde_json::json;
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};
use tunnel_storage::maintenance::recovery;
use zeroize::Zeroizing;

#[derive(Args)]
pub(crate) struct RecoveryArgs {
    #[command(flatten)]
    database: DatabaseArgs,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 查看恢复编号、阶段及旧网关隔离时间
    Status,
    /// 校验托管备份的数据库结构以及同一恢复点的安全材料
    Verify {
        #[arg(long)]
        recovery_id: String,
    },
    /// 确认旧网关和入口已隔离，废止旧报名邀请并阻止普通服务启动
    Enter {
        #[arg(long)]
        confirm_isolation: bool,
    },
    /// 按设备编号分页查看需要重新核验的设备
    Devices {
        #[arg(long)]
        recovery_id: String,
        #[arg(long)]
        after: Option<String>,
    },
    /// 使备份中的旧凭据和授权失效，并设置新的管理员密码
    Reset {
        #[arg(long)]
        recovery_id: String,
        #[arg(long)]
        admin_password_file: PathBuf,
    },
    /// 为已重新核验的设备签发短期邀请并写入尚不存在的普通文件
    Invite {
        #[arg(long)]
        recovery_id: String,
        #[arg(long)]
        device: String,
        #[arg(long)]
        output: PathBuf,
    },
    /// 确认恢复点和隔离状态，完成恢复并允许正常启动
    Finish {
        #[arg(long)]
        recovery_id: String,
        #[arg(long)]
        confirm_isolation: bool,
    },
}

pub(crate) async fn recover(args: RecoveryArgs) -> Result<()> {
    let writable = !matches!(
        args.command,
        Command::Status | Command::Verify { .. } | Command::Devices { .. }
    );
    let data = args.database.data.clone();
    let location = Location::resolve(args.database, writable).await?;
    let database = location.endpoint();
    let value = match args.command {
        Command::Status => json!(recovery::status(database).await?),
        Command::Verify { recovery_id } => {
            let recovery_id = recovery_id.parse().context("恢复编号无效")?;
            recovery::verify_managed(database, recovery_id, |binding| async {
                let digest = binding
                    .material_digest
                    .context("恢复点未完成托管材料登记")?;
                crate::run::verify_recovery_material(
                    &data,
                    binding.installation_id,
                    binding.database_nonce,
                    digest,
                )
                .await
            })
            .await?;
            json!({"recovery_id": recovery_id, "verified": true, "materials": "managed"})
        }
        Command::Enter { confirm_isolation } => {
            require_isolation(confirm_isolation)?;
            json!(recovery::enter(database).await?)
        }
        Command::Devices { recovery_id, after } => {
            let after = after
                .map(|text| text.parse().context("设备分页游标无效"))
                .transpose()?;
            json!(
                recovery::devices(
                    database,
                    recovery_id.parse().context("恢复编号无效")?,
                    after
                )
                .await?
            )
        }
        Command::Reset {
            recovery_id,
            admin_password_file,
        } => {
            let hash = tokio::task::spawn_blocking(move || new_password_hash(&admin_password_file))
                .await??;
            json!(
                recovery::reset(
                    database,
                    recovery_id.parse().context("恢复编号无效")?,
                    &hash
                )
                .await?
            )
        }
        Command::Invite {
            recovery_id,
            device,
            output,
        } => {
            let mut file = create_invitation_file(&output)?;
            let invitation = recovery::invite(
                database,
                recovery_id.parse().context("恢复编号无效")?,
                device.parse().context("设备编号无效")?,
            )
            .await?;
            file.write(Zeroizing::new(invitation.token).as_bytes())?;
            json!({"device": device, "expires_at": invitation.expires_at})
        }
        Command::Finish {
            recovery_id,
            confirm_isolation,
        } => {
            require_isolation(confirm_isolation)?;
            json!(recovery::finish(database, recovery_id.parse().context("恢复编号无效")?).await?)
        }
    };
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

fn require_isolation(confirmed: bool) -> Result<()> {
    ensure!(
        confirmed,
        "请先隔离旧网关和入口，再使用 --confirm-isolation"
    );
    Ok(())
}

fn new_password_hash(path: &Path) -> Result<Zeroizing<String>> {
    ensure!(path.metadata()?.is_file(), "新管理员密码必须使用普通文件");
    let file = File::open(path).context("打开新管理员密码文件失败")?;
    ensure!(file.metadata()?.is_file(), "新管理员密码必须使用普通文件");
    let mut value = Zeroizing::new(String::new());
    file.take(259)
        .read_to_string(&mut value)
        .context("读取新管理员密码失败")?;
    let password = value
        .strip_suffix("\r\n")
        .or_else(|| value.strip_suffix('\n'))
        .unwrap_or(&value);
    Ok(Zeroizing::new(tunnel_management::hash(password)?))
}

struct InvitationFile<'a> {
    path: &'a Path,
    file: Option<File>,
    completed: bool,
}

fn create_invitation_file(path: &Path) -> Result<InvitationFile<'_>> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).context("创建恢复邀请文件失败")?;
    Ok(InvitationFile {
        path,
        file: Some(file),
        completed: false,
    })
}

impl InvitationFile<'_> {
    fn write(&mut self, value: &[u8]) -> Result<()> {
        use std::io::Write;
        let file = self.file.as_mut().context("恢复邀请文件已关闭")?;
        file.write_all(value).context("写入恢复邀请失败")?;
        file.sync_all().context("同步恢复邀请失败")?;
        self.completed = true;
        Ok(())
    }
}

impl Drop for InvitationFile<'_> {
    fn drop(&mut self) {
        drop(self.file.take());
        if !self.completed {
            let _ = std::fs::remove_file(self.path);
        }
    }
}
