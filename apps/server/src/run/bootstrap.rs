//! 核对数据库与安全材料，完成管理员初始化后再启用监听

use crate::secret_storage;
use anyhow::{Context, Result, ensure};
use clap::{Args, builder::TypedValueParser};
use std::{
    env,
    path::{Path, PathBuf},
    sync::Arc,
};
use tunnel_pki::{self as pki, RootCaFiles};
use tunnel_storage::{Database, DeviceKeyCipher, notifications::NotificationCipher};
use tunnel_transport::{TransportToken, TransportTokenGate};
use zeroize::Zeroizing;

mod directory;
mod password;
use directory::{ManagedDirectory, Publisher};
pub(crate) use password::InitialPassword;

const EXTERNAL_INSTALLATION: &str = "external";
const ROOT_CA_DIRECTORY: &str = "cert";

/// 使用恢复点登记的信息检查托管材料，不执行首次部署或选择新代次。
pub(crate) async fn verify_recovery_material(
    data: &Path,
    installation_id: String,
    database_nonce: String,
    digest: String,
) -> Result<()> {
    let data = data.to_owned();
    let materials = tokio::task::spawn_blocking(move || {
        let path = secret_storage::default_path(&data, "managed", false)?;
        directory::verify_recovery(&path, &installation_id, &database_nonce, &digest)
    })
    .await??;
    let _ = materials.transport_token()?;
    NotificationCipher::from_keyring(&materials.path.join("notification-keys.json"))?;
    let _ = load_pki(&materials.path.join("pki"))?;
    Ok(())
}

/// 用于初始化部署身份和管理员的安全材料来源
#[derive(Args, Clone)]
pub(super) struct BootstrapArgs {
    /// 外部签发 CA 目录，使用时须同时提供外部通信口令
    #[arg(long)]
    pki: Option<PathBuf>,
    /// 首次托管安装使用的已签 PKI 目录，只含公开根和在线签发材料
    #[arg(
        long,
        env = "TUNNEL_MANAGED_PKI_SEED",
        conflicts_with = "pki",
        value_name = "DIR"
    )]
    managed_pki_seed: Option<PathBuf>,
    /// 生成或轮换 Tunnel CA 时使用的根证书，默认读取 cert/root.pem
    #[arg(
        long,
        env = "ROOT_CA_PEM_PATH",
        conflicts_with_all = ["pki", "managed_pki_seed"],
        value_name = "FILE"
    )]
    root_ca_pem_path: Option<PathBuf>,
    /// 生成或轮换 Tunnel CA 时使用的根私钥，默认读取 cert/root.key
    #[arg(
        long,
        env = "ROOT_CA_KEY_PATH",
        conflicts_with_all = ["pki", "managed_pki_seed"],
        value_name = "FILE"
    )]
    root_ca_key_path: Option<PathBuf>,
    /// 外部隧道入口口令文件
    #[arg(long, requires = "pki", conflicts_with = "transport_token_ring_file")]
    transport_token_file: Option<PathBuf>,
    /// 可热更新的外部隧道入口口令环文件
    #[arg(long, requires = "pki", value_name = "FILE")]
    transport_token_ring_file: Option<PathBuf>,
    /// 首次部署的管理员密码，已有管理员时忽略
    #[arg(
        long,
        env = "TUNNEL_INIT_ADMIN_PASSWORD",
        hide_env_values = true,
        value_name = "PASSWORD",
        value_parser = clap::builder::OsStringValueParser::new().map(InitialPassword::from_cli)
    )]
    admin_password: Option<InitialPassword>,
    /// 首次启动的管理员密码文件，已有管理员时忽略
    #[arg(
        long,
        env = "TUNNEL_ADMIN_PASSWORD_FILE",
        value_name = "FILE",
        value_parser = clap::builder::OsStringValueParser::new().map(PathBuf::from)
    )]
    admin_password_file: Option<PathBuf>,
    /// 设备 key 加密文件，默认在数据目录的 secrets 子目录中持久保存
    #[arg(long, env = "TUNNEL_DEVICE_KEY_SECRET_FILE", value_name = "FILE")]
    device_key_secret_file: Option<PathBuf>,
}

/// 同一网关代次使用的签发器、传输令牌与数据密钥
pub(super) struct DeploymentSecurity {
    pub(super) pki_path: PathBuf,
    pub(super) issuer: Arc<pki::Issuer>,
    pub(super) root: String,
    pub(super) token: TransportTokenGate,
    pub(super) notification_cipher: Option<Arc<NotificationCipher>>,
    pub(super) device_key_cipher: Arc<DeviceKeyCipher>,
    pub(super) managed: Option<Arc<dyn tunnel_management::ManagedMaterialPublisher>>,
    pub(super) rotation_root: Option<RootCaFiles>,
}

impl BootstrapArgs {
    /// 解析当前启动的初始管理员密码来源
    pub(super) fn select_admin_password(
        &mut self,
        configured: Option<InitialPassword>,
        prefer_file: bool,
    ) {
        let file = self.admin_password_file.take().map(InitialPassword::File);
        let direct = self.admin_password.take();
        self.admin_password = configured.or(if prefer_file { file } else { direct.or(file) });
    }

    /// 在访问或生成密钥前验证部署选项组合
    pub(super) fn validate(&self) -> Result<()> {
        if self.pki.is_some() {
            ensure!(
                self.transport_token_file.is_some() || self.transport_token_ring_file.is_some(),
                "指定 --pki 时须同时提供通信口令文件或口令环文件"
            );
        } else {
            ensure!(
                env::var_os("TUNNEL_NOTIFICATION_KEYRING_FILE").is_none(),
                "外部通知密钥须与外部 PKI 和通信口令一起配置"
            );
        }
        Ok(())
    }

    /// 取得与数据库绑定的部署安全材料并完成管理员初始化
    pub(super) async fn load(self, database: &Database, data: &Path) -> Result<DeploymentSecurity> {
        let admin_password = self.admin_password;
        let initial_hash: Option<Zeroizing<String>> = if database.needs_admin_password().await? {
            let source = admin_password.clone();
            Some(tokio::task::spawn_blocking(move || password::initial_hash(source)).await??)
        } else {
            None
        };
        let registered = database.bootstrap_binding().await?;
        let device_key_cipher = Arc::new(
            crate::device_key_secret::load(
                data,
                self.device_key_secret_file,
                registered.is_none() && !database.has_client_keys().await?,
            )
            .await?,
        );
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
            let security = DeploymentSecurity::load(pki, token, cipher, device_key_cipher)?;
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
            let data = data.to_owned();
            let seed_path = self.managed_pki_seed;
            let root_directory = Path::new(ROOT_CA_DIRECTORY);
            let root = RootCaFiles::new(
                self.root_ca_pem_path
                    .unwrap_or_else(|| root_directory.join("root.pem")),
                self.root_ca_key_path
                    .unwrap_or_else(|| root_directory.join("root.key")),
            );
            let (directory, seed, rotation_root) = tokio::task::spawn_blocking(move || {
                let path = secret_storage::default_path(&data, "managed", registered.is_none())?;
                let expected = registered
                    .as_ref()
                    .map(|binding| binding.installation_id.as_str());
                let directory = ManagedDirectory::open(path, expected)?;
                let seed = directory.prepare_seed(
                    registered
                        .as_ref()
                        .and_then(|binding| binding.material_digest.as_deref()),
                    seed_path.as_deref(),
                    &root,
                )?;
                Ok::<_, anyhow::Error>((directory, seed, seed_path.is_none().then_some(root)))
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
            let token = materials.transport_token()?;
            let cipher =
                NotificationCipher::from_keyring(&material_path.join("notification-keys.json"))?;
            let mut security = DeploymentSecurity::load(
                material_path.join("pki"),
                token,
                Some(cipher),
                device_key_cipher,
            )?;
            database
                .finish_bootstrap(directory.installation_id(), &materials.digest)
                .await?;
            security.managed = Some(Arc::new(Publisher::new(
                &directory,
                database_nonce,
                materials.digest,
            )));
            security.rotation_root = rotation_root;
            // 初始化账号结束前保留卷锁，同一个卷始终由一个进程执行引导
            (security, Some(directory))
        };
        database
            .bootstrap_admin(initial_hash.as_ref().map(|hash| hash.as_str()))
            .await?;
        if let Some(password) = admin_password {
            password.clear();
        }
        Ok(security)
    }
}

impl DeploymentSecurity {
    fn load(
        pki_path: PathBuf,
        token: TransportTokenGate,
        notification_cipher: Option<NotificationCipher>,
        device_key_cipher: Arc<DeviceKeyCipher>,
    ) -> Result<Self> {
        let (issuer, root) = load_pki(&pki_path)?;
        Ok(Self {
            pki_path,
            issuer,
            root,
            token,
            notification_cipher: notification_cipher.map(Arc::new),
            device_key_cipher,
            managed: None,
            rotation_root: None,
        })
    }
}

fn load_pki(path: &Path) -> Result<(Arc<pki::Issuer>, String)> {
    let issuer = Arc::new(pki::Issuer::load(path).context("加载设备签发 CA")?);
    let root = std::fs::read_to_string(path.join("root.pem")).context("读取设备根证书")?;
    Ok((issuer, root))
}
