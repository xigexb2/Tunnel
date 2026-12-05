//! 核对数据库中的安全材料，完成管理员初始化后再启用监听

use anyhow::{Context, Result, ensure};
use clap::{Args, builder::TypedValueParser};
use std::{
    env,
    path::{Path, PathBuf},
    sync::Arc,
};
use tunnel_pki::{self as pki, RootCaFiles, TrustMaterial};
use tunnel_storage::{Database, DeviceKeyCipher, notifications::NotificationCipher};
use tunnel_transport::TransportTokenGate;
use zeroize::Zeroizing;

mod material;
mod password;
mod publisher;
use material::Materials;
pub(crate) use password::InitialPassword;
use publisher::Publisher;

const ROOT_CA_DIRECTORY: &str = "cert";

/// 用数据库恢复点登记的摘要验证完整的托管安全材料
pub(crate) fn verify_recovery_material(materials: &[u8], digest: &str) -> Result<()> {
    Materials::verified(materials, digest).map(drop)
}

/// 用于首次导入部署身份及创建管理员的材料来源
#[derive(Args, Clone)]
pub(super) struct BootstrapArgs {
    /// 首次导入外部签发 CA 的目录，须同时提供初始通信口令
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
    /// 首次导入隧道入口口令的文件
    #[arg(long, requires = "pki", conflicts_with = "transport_token_ring_file")]
    transport_token_file: Option<PathBuf>,
    /// 首次导入隧道入口口令环的文件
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
    /// 首次导入设备凭据包装密钥，默认在数据库初始化时生成
    #[arg(long, env = "TUNNEL_DEVICE_KEY_SECRET_FILE", value_name = "FILE")]
    device_key_secret_file: Option<PathBuf>,
}

/// 同一网关代次使用的签发器、传输令牌与数据密钥
pub(super) struct DeploymentSecurity {
    pub(super) trust: Arc<TrustMaterial>,
    pub(super) issuer: Arc<pki::Issuer>,
    pub(super) root: String,
    pub(super) token: TransportTokenGate,
    pub(super) notification_cipher: Option<Arc<NotificationCipher>>,
    pub(super) device_key_cipher: Arc<DeviceKeyCipher>,
    pub(super) managed: Option<Arc<dyn tunnel_management::ManagedMaterialPublisher>>,
    pub(super) rotation_root: Option<RootCaFiles>,
}

/// 首次安装时写入数据库的在线安全材料及设备凭据包装密钥。
struct InitialMaterials {
    snapshot: Zeroizing<Vec<u8>>,
    device_key: Zeroizing<[u8; 32]>,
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

    /// 在访问或生成密钥前验证首次外部导入选项
    pub(super) fn validate(&self) -> Result<()> {
        if self.pki.is_some() {
            ensure!(
                self.transport_token_file.is_some() || self.transport_token_ring_file.is_some(),
                "指定 --pki 时须同时提供初始通信口令文件或口令环文件"
            );
        }
        Ok(())
    }

    /// 从原子登记的数据库快照重建安全材料并完成管理员初始化
    pub(super) async fn load(mut self, database: &Database) -> Result<DeploymentSecurity> {
        let admin_password = self.admin_password.take();
        let initial_hash: Option<Zeroizing<String>> = if database.needs_admin_password().await? {
            let source = admin_password.clone();
            Some(tokio::task::spawn_blocking(move || password::initial_hash(source)).await??)
        } else {
            None
        };
        let rotation_root = self.rotation_root();
        let mut binding = database.bootstrap_binding().await?;
        if binding.is_none() {
            ensure!(
                !database.has_bootstrap_security_state().await?,
                "数据库已有业务身份或加密配置，但缺少托管安全材料"
            );
            let initial = tokio::task::spawn_blocking(move || self.initialize()).await??;
            let digest = pki::fingerprint(&initial.snapshot);
            database
                .initialize_managed_bootstrap(
                    &pki::random_secret(),
                    &digest,
                    &initial.snapshot,
                    initial.device_key.as_ref(),
                )
                .await?;
            // 唯一键失败说明另一进程已初始化，运行时一律重读提交结果
            binding = database.bootstrap_binding().await?;
        }
        let binding = binding.context("数据库初始化登记丢失")?;
        let digest = binding
            .material_digest
            .context("数据库未完成托管材料登记")?;
        let installed = Materials::load(database, &digest).await?;
        let token = installed.transport_token()?;
        let cipher = installed.notification_cipher()?;
        let trust = Arc::new(installed.trust);
        let root = trust.root_pem().to_owned();
        let issuer = Arc::new(trust.issuer().context("加载设备签发 CA")?);
        let device_key_cipher = Arc::new(crate::device_key_secret::load(database).await?);
        let rotation_root = tokio::task::spawn_blocking({
            let trust = trust.clone();
            move || {
                let description = trust.describe()?;
                Ok::<_, anyhow::Error>(
                    rotation_root
                        .check_signing_root(&description.signing_root)
                        .is_ok()
                        .then_some(rotation_root),
                )
            }
        })
        .await??;
        database
            .bootstrap_admin(initial_hash.as_ref().map(|hash| hash.as_str()))
            .await?;
        if let Some(password) = admin_password {
            password.clear();
        }
        Ok(DeploymentSecurity {
            trust,
            issuer,
            root,
            token,
            notification_cipher: Some(Arc::new(cipher)),
            device_key_cipher,
            managed: Some(Arc::new(Publisher::new(
                binding.installation_id,
                binding.database_nonce,
                digest,
            ))),
            rotation_root,
        })
    }

    fn initialize(self) -> Result<InitialMaterials> {
        let trust = match self.pki.as_ref().or(self.managed_pki_seed.as_ref()) {
            Some(path) => TrustMaterial::load(path).context("导入首次安装 PKI 材料")?,
            None => TrustMaterial::from_issued(self.rotation_root().issue()?)?,
        };
        let keyring = env::var_os("TUNNEL_NOTIFICATION_KEYRING_FILE").map(PathBuf::from);
        let material = Materials::initial(
            trust,
            self.transport_token_file.as_deref(),
            self.transport_token_ring_file.as_deref(),
            keyring.as_deref(),
        )?;
        let device_key = crate::device_key_secret::initial(self.device_key_secret_file.as_deref())?;
        Ok(InitialMaterials {
            snapshot: material.encode()?,
            device_key,
        })
    }

    fn rotation_root(&self) -> RootCaFiles {
        let directory = Path::new(ROOT_CA_DIRECTORY);
        RootCaFiles::new(
            self.root_ca_pem_path
                .clone()
                .unwrap_or_else(|| directory.join("root.pem")),
            self.root_ca_key_path
                .clone()
                .unwrap_or_else(|| directory.join("root.key")),
        )
    }
}
