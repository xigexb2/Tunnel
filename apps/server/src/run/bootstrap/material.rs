//! 数据库托管的安全材料及其部署输入

mod keyring;
mod transport;

use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::{fs, io::Read, path::Path};
use tunnel_management::ManagedReplacement;
use tunnel_pki::{self as pki, TrustMaterial};
use tunnel_storage::{Database, MANAGED_MATERIAL_NAMESPACE, notifications::NotificationCipher};
use tunnel_transport::TransportTokenGate;
use zeroize::Zeroizing;

const MAX_MATERIAL_BYTES: usize = 128 * 1024;

/// 组合由同一摘要选择，避免分别读取时混合不同轮换代次
pub(super) struct Materials {
    pub(super) trust: TrustMaterial,
    transport: transport::Ring,
    keyring: Zeroizing<String>,
}

/// 拥有候选输入，供后台阻塞线程验证材料及读取部署文件
pub(super) enum Replacement {
    Trust {
        material: TrustMaterial,
        generation: String,
    },
    Keyring {
        path: std::path::PathBuf,
        digest: String,
    },
    GeneratedKeyring {
        generation: String,
    },
    TransportToken {
        retire: bool,
    },
}

impl From<ManagedReplacement<'_>> for Replacement {
    fn from(replacement: ManagedReplacement<'_>) -> Self {
        match replacement {
            ManagedReplacement::Trust {
                material,
                generation,
            } => Self::Trust {
                material: material.clone(),
                generation: generation.to_owned(),
            },
            ManagedReplacement::Keyring { path, digest } => Self::Keyring {
                path: path.to_owned(),
                digest: digest.to_owned(),
            },
            ManagedReplacement::GeneratedKeyring { generation } => Self::GeneratedKeyring {
                generation: generation.to_owned(),
            },
            ManagedReplacement::TransportToken { retire } => Self::TransportToken { retire },
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recorded {
    root: String,
    issuer: String,
    key: Zeroizing<String>,
    transport: transport::Ring,
    keyring: Zeroizing<String>,
}

impl Materials {
    /// 初始化尚未登记的安装，外部路径只作为一次性导入来源
    pub(super) fn initial(
        trust: TrustMaterial,
        token: Option<&Path>,
        token_ring: Option<&Path>,
        keyring: Option<&Path>,
    ) -> Result<Self> {
        let transport = transport::Ring::initial(token, token_ring)?;
        let keyring = match keyring {
            Some(path) => read_private(path, keyring::MAX_BYTES)?,
            None => keyring::initial()?,
        };
        let materials = Self {
            trust,
            transport,
            keyring,
        };
        materials.validate()?;
        ensure!(
            materials.trust.issuer()?.expires_at() >= pki::now() + 3600,
            "中间 CA 剩余有效期不足一小时"
        );
        Ok(materials)
    }

    /// 验证数据库字节与选择摘要一致后，再读证书与密钥
    pub(super) async fn load(database: &Database, digest: &str) -> Result<Self> {
        let bytes = Zeroizing::new(
            database
                .runtime_value(MANAGED_MATERIAL_NAMESPACE, digest)
                .await?
                .context("数据库缺少已登记的托管安全材料")?,
        );
        let digest = digest.to_owned();
        tokio::task::spawn_blocking(move || Self::verified(&bytes, &digest)).await?
    }

    /// 校验数据库恢复点引用的摘要和安全材料
    pub(super) fn verified(bytes: &[u8], digest: &str) -> Result<Self> {
        ensure!(
            pki::fingerprint(bytes) == digest,
            "托管安全材料与数据库登记摘要不一致"
        );
        Self::decode(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_MATERIAL_BYTES,
            "数据库托管材料超出长度上限"
        );
        let record: Recorded =
            serde_json::from_slice(bytes).map_err(|_| anyhow!("数据库托管材料格式无效"))?;
        let materials = Self {
            trust: TrustMaterial::new(record.root, record.issuer, record.key)?,
            transport: record.transport,
            keyring: record.keyring,
        };
        materials.validate()?;
        Ok(materials)
    }

    /// 以固定字段顺序编码整个代次，摘要同时覆盖签发材料、口令与密钥环
    pub(super) fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = Zeroizing::new(serde_json::to_vec(&Recorded {
            root: self.trust.root_pem().to_owned(),
            issuer: self.trust.issuer_pem().to_owned(),
            key: Zeroizing::new(self.trust.key_pem().to_owned()),
            transport: self.transport.clone(),
            keyring: self.keyring.clone(),
        })?);
        ensure!(
            bytes.len() <= MAX_MATERIAL_BYTES,
            "数据库托管材料超出长度上限"
        );
        Ok(bytes)
    }

    /// 在复制得到的完整代次上替换本次轮换负责的材料
    pub(super) fn replace(&mut self, replacement: Replacement) -> Result<()> {
        match replacement {
            Replacement::Trust {
                material,
                generation,
            } => {
                ensure!(
                    material.describe()?.generation() == generation,
                    "候选签发材料与已批准的代次不一致"
                );
                self.trust = material;
            }
            Replacement::Keyring { path, digest } => {
                let keyring = read_private(&path, keyring::MAX_BYTES)?;
                ensure!(
                    pki::fingerprint(keyring.as_bytes()) == digest,
                    "候选通知密钥环在校验后发生变化"
                );
                self.keyring = keyring;
            }
            Replacement::GeneratedKeyring { generation } => {
                self.keyring = keyring::generate(&self.keyring, &generation)?;
            }
            Replacement::TransportToken { retire } => {
                self.transport = self.transport.rotate(retire)?;
            }
        }
        self.validate()
    }

    fn validate(&self) -> Result<()> {
        self.transport_token()?;
        self.notification_cipher()?;
        Ok(())
    }

    pub(super) fn transport_token(&self) -> Result<TransportTokenGate> {
        self.transport.gate()
    }

    pub(super) fn notification_cipher(&self) -> Result<NotificationCipher> {
        NotificationCipher::from_keyring_bytes(self.keyring.as_bytes())
    }
}

/// 只读取有限大小的普通部署文件
fn read_input(path: &Path, limit: u64, private: bool) -> Result<Zeroizing<String>> {
    ensure!(fs::metadata(path)?.is_file(), "部署材料须使用普通文件");
    let file = fs::File::open(path).context("打开外部部署材料")?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "部署材料须使用普通文件");
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "部署材料仅允许所有者访问"
        );
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut contents = Zeroizing::new(String::new());
    file.take(limit + 1).read_to_string(&mut contents)?;
    ensure!(contents.len() as u64 <= limit, "部署材料超出长度上限");
    Ok(contents)
}

/// 通知包装密钥维持 Unix 文件私有权限要求
fn read_private(path: &Path, limit: u64) -> Result<Zeroizing<String>> {
    read_input(path, limit, true)
}
