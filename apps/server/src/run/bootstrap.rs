//! 核对数据库与安全材料，完成管理员初始化后再启用监听

use anyhow::{Context, Result, ensure};
use clap::Args;
use std::{
    env,
    path::{Path, PathBuf},
    sync::Arc,
};
use tunnel_pki as pki;
use tunnel_storage::{Database, notifications::NotificationCipher};
use tunnel_transport::{TransportToken, TransportTokenGate};

mod directory;
mod password;
use directory::{ManagedDirectory, Publisher};

const EXTERNAL_INSTALLATION: &str = "external";

/// 使用恢复点登记的信息检查托管材料，不执行首次部署或选择新代次。
pub(crate) async fn verify_recovery_material(
    data: &Path,
    installation_id: String,
    database_nonce: String,
    digest: String,
) -> Result<()> {
    let path = data.join("managed");
    let materials = tokio::task::spawn_blocking(move || {
        directory::verify_recovery(&path, &installation_id, &database_nonce, &digest)
    })
    .await??;
    let token = materials.transport_token().await?;
    let cipher = NotificationCipher::from_keyring(&materials.path.join("notification-keys.json"))?;
    let enroll = materials.enrollment_root.is_some();
    let _ = DeploymentSecurity::load(
        materials.path.join("pki"),
        token,
        Some(cipher),
        None,
        materials.enrollment_root,
        enroll,
    )?;
    Ok(())
}

#[derive(Args, Clone)]
pub(super) struct BootstrapArgs {
    /// 外部签发 CA 目录，使用时须同时提供外部通信口令
    #[arg(long)]
    pki: Option<PathBuf>,
    /// 首次托管安装使用的已签 PKI 目录，只含公开根和在线签发材料
    #[arg(
        long,
        env = "XIGEXB_MANAGED_PKI_SEED",
        conflicts_with = "pki",
        value_name = "DIR"
    )]
    managed_pki_seed: Option<PathBuf>,
    /// 外部隧道入口口令文件
    #[arg(long, requires = "pki", conflicts_with = "transport_token_ring_file")]
    transport_token_file: Option<PathBuf>,
    /// 可热更新的外部隧道入口口令环文件
    #[arg(long, requires = "pki", value_name = "FILE")]
    transport_token_ring_file: Option<PathBuf>,
    /// 首次启动的管理员密码文件，已有管理员时忽略
    #[arg(long, env = "XIGEXB_ADMIN_PASSWORD_FILE", value_name = "FILE")]
    admin_password_file: Option<PathBuf>,
}

pub(super) struct DeploymentSecurity {
    pub(super) pki_path: PathBuf,
    pub(super) issuer: Arc<pki::Issuer>,
    pub(super) root: String,
    pub(super) enrollment_client_ca: Option<String>,
    pub(super) token: TransportTokenGate,
    pub(super) notification_cipher: Option<Arc<NotificationCipher>>,
    pub(super) managed: Option<Arc<dyn tunnel_management::ManagedMaterialPublisher>>,
}

impl BootstrapArgs {
    pub(super) fn validate(&self, enroll: bool, external_enrollment_root: bool) -> Result<()> {
        if self.pki.is_some() {
            ensure!(
                self.transport_token_file.is_some() || self.transport_token_ring_file.is_some(),
                "指定 --pki 时须同时提供通信口令文件或口令环文件"
            );
            ensure!(
                !enroll || external_enrollment_root,
                "外部 PKI 部署启用报名入口时须提供 --enrollment-client-ca"
            );
        } else {
            ensure!(
                env::var_os("XIGEXB_NOTIFICATION_KEY_FILE").is_none()
                    && env::var_os("XIGEXB_NOTIFICATION_KEYRING_FILE").is_none(),
                "外部通知密钥须与外部 PKI 和通信口令一起配置"
            );
        }
        Ok(())
    }

    pub(super) async fn load(
        self,
        database: &Database,
        data: &Path,
        enroll: bool,
        external_enrollment: Option<PathBuf>,
    ) -> Result<DeploymentSecurity> {
        let external_enrollment = if let Some(path) = external_enrollment {
            Some(read_enrollment_roots(path).await?)
        } else {
            None
        };
        let registered = database.bootstrap_binding().await?;
        let initial_hash = if database.needs_admin_password().await? {
            Some(
                tokio::task::spawn_blocking(move || {
                    password::initial_hash(self.admin_password_file)
                })
                .await??,
            )
        } else {
            None
        };
        let (security, _directory) = if let Some(pki) = self.pki {
            ensure!(
                registered
                    .as_ref()
                    .is_none_or(|binding| binding.installation_id == EXTERNAL_INSTALLATION),
                "数据库已使用托管安全材料，请使用原数据卷和启动配置"
            );
            let token = match (self.transport_token_file, self.transport_token_ring_file) {
                (Some(path), None) => TransportTokenGate::fixed(TransportToken::load(&path).await?),
                (None, Some(path)) => TransportTokenGate::from_ring(path).await?,
                _ => anyhow::bail!("须选择外部口令文件或口令环文件"),
            };
            let cipher = NotificationCipher::from_env()?;
            let security =
                DeploymentSecurity::load(pki, token, cipher, external_enrollment, None, enroll)?;
            database.reserve_bootstrap(EXTERNAL_INSTALLATION).await?;
            (security, None)
        } else {
            ensure!(
                registered
                    .as_ref()
                    .is_none_or(|binding| binding.installation_id != EXTERNAL_INSTALLATION),
                "数据库已使用外部安全材料，请提供原 PKI 和通信口令"
            );
            ensure!(
                registered.is_some() || !database.has_external_security_state().await?,
                "已有设备或通知渠道需要保留原安全材料，请提供原 PKI 和通信口令"
            );
            let path = data.join("managed");
            let seed_path = self.managed_pki_seed;
            let (directory, seed, external_enrollment) = tokio::task::spawn_blocking(move || {
                let expected = registered
                    .as_ref()
                    .map(|binding| binding.installation_id.as_str());
                let directory = ManagedDirectory::open(path, expected)?;
                let seed = directory.prepare_seed(
                    registered
                        .as_ref()
                        .and_then(|binding| binding.material_digest.as_deref()),
                    seed_path.as_deref(),
                    enroll,
                    external_enrollment.as_deref(),
                )?;
                Ok::<_, anyhow::Error>((directory, seed, external_enrollment))
            })
            .await??;
            let registered = database
                .reserve_bootstrap(directory.installation_id())
                .await?;
            let (directory, materials, database_nonce) = tokio::task::spawn_blocking(move || {
                directory.bind_database(
                    &registered.database_nonce,
                    registered.material_digest.is_some(),
                )?;
                let materials = directory.materials(registered.material_digest.as_deref(), seed)?;
                Ok::<_, anyhow::Error>((directory, materials, registered.database_nonce))
            })
            .await??;
            let material_path = &materials.path;
            let token = materials.transport_token().await?;
            let cipher =
                NotificationCipher::from_keyring(&material_path.join("notification-keys.json"))?;
            let mut security = DeploymentSecurity::load(
                material_path.join("pki"),
                token,
                Some(cipher),
                external_enrollment,
                materials.enrollment_root,
                enroll,
            )?;
            database
                .finish_bootstrap(directory.installation_id(), &materials.digest)
                .await?;
            security.managed = Some(Arc::new(Publisher::new(
                &directory,
                database_nonce,
                materials.digest,
            )));
            // 初始化账号结束前保留卷锁，同一个卷始终由一个进程执行引导
            (security, Some(directory))
        };
        database
            .bootstrap_admin(initial_hash.as_ref().map(|hash| hash.as_str()))
            .await?;
        Ok(security)
    }
}

impl DeploymentSecurity {
    fn load(
        pki: PathBuf,
        token: TransportTokenGate,
        notification_cipher: Option<NotificationCipher>,
        external_enrollment: Option<String>,
        managed_enrollment: Option<String>,
        enroll: bool,
    ) -> Result<Self> {
        let issuer = Arc::new(pki::Issuer::load(&pki).context("加载设备签发 CA")?);
        let root = std::fs::read_to_string(pki.join("root.pem")).context("读取设备根证书")?;
        let enrollment_client_ca = if let Some(external) = external_enrollment {
            Some(external)
        } else if enroll {
            Some(
                managed_enrollment
                    .context("当前部署缺少托管报名根，请提供独立的 --enrollment-client-ca")?,
            )
        } else {
            None
        };
        if let Some(enrollment) = &enrollment_client_ca {
            issuer.verify_enrollment_roots(&root, enrollment)?;
        }
        Ok(Self {
            pki_path: pki,
            issuer,
            root,
            enrollment_client_ca,
            token,
            notification_cipher: notification_cipher.map(Arc::new),
            managed: None,
        })
    }
}

async fn read_enrollment_roots(path: PathBuf) -> Result<String> {
    use tokio::io::AsyncReadExt;
    const LIMIT: u64 = 64 * 1024;
    ensure!(
        tokio::fs::metadata(&path).await?.is_file(),
        "报名根 CA 必须使用普通文件"
    );
    let file = tokio::fs::File::open(path).await.context("读取报名根 CA")?;
    ensure!(
        file.metadata().await?.is_file(),
        "报名根 CA 必须使用普通文件"
    );
    let mut pem = String::new();
    file.take(LIMIT + 1)
        .read_to_string(&mut pem)
        .await
        .context("读取报名根 CA PEM")?;
    ensure!(pem.len() as u64 <= LIMIT, "报名根 CA 文件超过 64 KiB");
    Ok(pem)
}
