//! v0.0.1-v0.0.3 已安装网关的启动交接。旧参数不用于新安装，也不创建固定业务监听。

use super::RunArgs;
use crate::Driver;
use anyhow::{Result, bail, ensure};
use clap::Args;
use std::{net::SocketAddr, path::PathBuf};

/// 旧部署直接更换程序时仍可能携带这些参数。新配置和帮助仅提供当前入口。
#[derive(Args, Clone)]
pub(super) struct LegacyArgs {
    #[arg(long, hide = true)]
    managed_pki_seed: Option<PathBuf>,
    #[arg(long, hide = true)]
    admin_password_file: Option<PathBuf>,
    #[arg(skip)]
    configured_password: bool,
    #[arg(long, hide = true)]
    http_proxy: Option<SocketAddr>,
    #[arg(long, hide = true)]
    https_proxy: Option<SocketAddr>,
    #[arg(long, hide = true)]
    https_terminate: Option<SocketAddr>,
    #[arg(long,hide=true,num_args=0..=1,require_equals=true,default_missing_value="true")]
    public_listen_always: Option<bool>,
}

impl RunArgs {
    /// 在日志目录、数据库锁和备份服务初始化之前确定数据库与旧监听参数。
    pub(crate) fn finish_config(
        &mut self,
        explicit_database: bool,
        configured_password: bool,
    ) -> Result<()> {
        let db = &mut self.database;
        if let Some(url) = db.database_url.as_deref() {
            // 旧官方镜像在 app.yml 中选择 MySQL，Compose 只传连接串。禁止静默改用 SQLite。
            let inferred = match url.split_once("://").map(|(scheme, _)| scheme) {
                Some(name) if name.eq_ignore_ascii_case("mysql") => Driver::Mysql,
                Some(name)
                    if name.eq_ignore_ascii_case("postgres")
                        || name.eq_ignore_ascii_case("postgresql") =>
                {
                    Driver::Postgres
                }
                _ => bail!(
                    "数据库连接串须以 mysql://、postgres:// 或 postgresql:// 开头，SQLite 请移除连接串"
                ),
            };
            ensure!(
                !explicit_database
                    || std::mem::discriminant(&db.database) == std::mem::discriminant(&inferred),
                "数据库类型与连接串不匹配，请检查 TUNNEL_DATABASE 和 TUNNEL_DATABASE_URL"
            );
            db.database = inferred;
        }
        if !matches!(db.database, Driver::Sqlite) {
            ensure!(db.database_url.is_some(), "请设置数据库连接字符串");
        }
        let legacy = &mut self.bootstrap.upgrade;
        legacy.configured_password = configured_password;
        if legacy.present() && matches!(db.database, Driver::Sqlite) {
            let existing = db.data.resolve()?.join("state.db");
            ensure!(
                existing
                    .metadata()
                    .is_ok_and(|m| m.is_file() && m.len() > 0),
                "检测到旧版启动参数但未找到原 SQLite 数据文件。请检查原数据库连接与数据卷。首次安装请移除旧配置，通过 --admin-password 或 TUNNEL_INIT_ADMIN_PASSWORD 设置口令"
            );
        }
        let https_port = legacy.https_proxy.map(|address| address.port());
        ensure!(https_port != Some(0), "旧 HTTPS 透传监听端口不能为零");
        // 仅 run 调用本入口，导出、检查及独立维护命令不得自动升级。
        tunnel_storage::enable_gateway_upgrade(https_port);
        Ok(())
    }
}

impl LegacyArgs {
    fn present(&self) -> bool {
        let fixed_ports = self.http_proxy.is_some()
            || self.https_proxy.is_some()
            || self.https_terminate.is_some()
            || self.public_listen_always.is_some();
        let old_password = self.configured_password || self.admin_password_file.is_some();
        fixed_ports || old_password || self.managed_pki_seed.is_some()
    }

    /// 只有安装登记已存在时才允许旧启动参数，不访问密码文件和旧签发目录。
    pub(super) fn check_installation(&self, installed: bool) -> Result<()> {
        if !self.present() {
            return Ok(());
        }
        ensure!(
            installed,
            "检测到 v0.0.1-v0.0.3 启动参数，但当前数据库没有安装登记。请检查原数据库连接与数据卷。首次安装请移除旧参数，通过 --admin-password 或 TUNNEL_INIT_ADMIN_PASSWORD 设置口令，并使用默认 cert 目录或 TUNNEL_CERT_PATH"
        );
        tracing::warn!(
            "已识别 v0.0.1-v0.0.3 启动参数，使用库中已登记的身份与管理员。公网监听由业务配置按需启用，升级完成后请移除旧参数"
        );
        Ok(())
    }
}
