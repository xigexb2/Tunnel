//! 核对数据库中的安全材料，完成管理员初始化后再启用监听

use anyhow::{Context, Result, ensure};
use clap::Args;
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
pub(crate) use password::AdminPasswordArgs;
use publisher::Publisher;

const DEFAULT_CERT_PATH: &str = "cert";

/// 用数据库恢复点登记的摘要验证完整的托管安全材料
pub(crate) fn verify_recovery_material(materials: &[u8], digest: &str) -> Result<()> {
    Materials::verified(materials, digest).map(drop)
}

/// 用于首次导入部署身份及创建管理员的材料来源
#[derive(Args, Clone)]
pub(super) struct BootstrapArgs {
    #[command(flatten)]
    pub(super) upgrade: super::upgrade::LegacyArgs,
    /// 首次导入外部签发 CA 的目录，须同时提供初始通信口令
    #[arg(long)]
    pki: Option<PathBuf>,
    /// 根证书和私钥所在的目录，默认为工作目录下的 cert/，首次启动自动签发 Tunnel CA。
    #[arg(
        long,
        env = "TUNNEL_CERT_PATH",
        conflicts_with = "pki",
        value_name = "DIR"
    )]
    tunnel_cert_path: Option<PathBuf>,
    /// 生成或轮换 Tunnel CA 时使用的根证书，默认读取 cert/root.pem
    #[arg(
        long,
        env = "ROOT_CA_PEM_PATH",
        conflicts_with_all = ["pki", "tunnel_cert_path"],
        value_name = "FILE"
    )]
    root_ca_pem_path: Option<PathBuf>,
    /// 生成或轮换 Tunnel CA 时使用的根私钥，默认读取 cert/root.key
    #[arg(
        long,
        env = "ROOT_CA_KEY_PATH",
        conflicts_with_all = ["pki", "tunnel_cert_path"],
        value_name = "FILE"
    )]
    root_ca_key_path: Option<PathBuf>,
    /// 首次导入隧道入口口令的文件
    #[arg(long, requires = "pki", conflicts_with = "transport_token_ring_file")]
    transport_token_file: Option<PathBuf>,
    /// 首次导入隧道入口口令环的文件
    #[arg(long, requires = "pki", value_name = "FILE")]
    transport_token_ring_file: Option<PathBuf>,
    #[command(flatten)]
    password: AdminPasswordArgs,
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
    /// 在连接数据库前检查启动参数，不要求已有安装重新提供首次签发目录。
    pub(super) fn prepare(&self) -> Result<()> {
        if self.pki.is_some() {
            ensure!(
                self.transport_token_file.is_some() || self.transport_token_ring_file.is_some(),
                "指定 --pki 时须同时提供初始通信口令文件或口令环文件"
            );
        }
        ensure!(
            !self.cert_directory().as_os_str().is_empty(),
            "证书目录不能为空"
        );
        Ok(())
    }

    /// 仅首次安装准备目录，避免已安装实例恢复时要求工作目录可写。
    async fn prepare_certificate_directory(&self) -> Result<()> {
        if self.pki.is_some()
            || (self.root_ca_pem_path.is_some() && self.root_ca_key_path.is_some())
        {
            return Ok(());
        }
        let directory = self.cert_directory();
        let mut builder = tokio::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder
            .create(directory)
            .await
            .with_context(|| format!("创建证书目录 {}", directory.display()))
    }

    /// 从原子登记的数据库快照重建安全材料并完成管理员初始化
    pub(super) async fn load(mut self, database: &Database) -> Result<DeploymentSecurity> {
        let mut binding = database.bootstrap_binding().await?;
        self.upgrade.check_installation(binding.is_some())?;
        if binding.is_none() {
            self.prepare_certificate_directory().await?;
        }
        let admin_password = std::mem::take(&mut self.password);
        let initial_hash: Option<Zeroizing<String>> = if database.needs_admin_password().await? {
            let source = admin_password.clone();
            Some(source.hash().await?)
        } else {
            None
        };
        let rotation_root = self.rotation_root();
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
        admin_password.clear();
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
        let trust = self.initial_trust()?;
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

    fn cert_directory(&self) -> &Path {
        self.tunnel_cert_path
            .as_deref()
            .unwrap_or_else(|| Path::new(DEFAULT_CERT_PATH))
    }

    /// 根私钥就绪时直接签发。离线签发部署只提供在线材料，不需要挂载根私钥。
    fn initial_trust(&self) -> Result<TrustMaterial> {
        if let Some(path) = &self.pki {
            return TrustMaterial::load(path).context("导入首次安装 PKI 材料");
        }
        if self.root_ca_pem_path.is_none()
            && self.root_ca_key_path.is_none()
            && !self.cert_directory().join("root.key").try_exists()?
        {
            let directory = self.cert_directory();
            for name in ["issuer.pem", "issuer.key"] {
                match directory.join(name).symlink_metadata() {
                    Ok(_) => {
                        return TrustMaterial::load(directory)
                            .context("导入证书目录中的在线签发材料");
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error).context("检查在线签发材料"),
                }
            }
        }
        TrustMaterial::from_issued(self.rotation_root().issue()?)
    }

    fn rotation_root(&self) -> RootCaFiles {
        let directory = self.cert_directory();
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
