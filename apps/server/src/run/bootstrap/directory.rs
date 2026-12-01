//! 托管目录用文件锁串行发布材料，在数据库登记后校验完整代次

use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
};
use tunnel_pki as pki;
use zeroize::Zeroizing;

const INSTALLATION: &str = "installation.id";
const INSTALLATION_TEMP: &str = ".installation.tmp";
const DATABASE_BINDING: &str = "database.id";
const DATABASE_BINDING_TEMP: &str = ".database.tmp";
const MATERIALS: &str = "materials";
const MATERIALS_TEMP: &str = ".materials.tmp";
mod generation;
mod seed;
pub(super) use generation::Publisher;
use seed::Seed;
const ENROLLMENT_ROOT: &str = "pki/enrollment-root.pem";
const TRANSPORT_RING: &str = "transport-ring.json";
const TRANSPORT_RING_LIMIT: u64 = 1024;
const FINGERPRINT_FILES: [(&str, u64); 5] = [
    ("pki/root.pem", 64 * 1024),
    ("pki/issuer.pem", 32 * 1024),
    ("pki/issuer.key", 8 * 1024),
    ("transport.token", 46),
    ("notification-keys.json", 4096),
];

pub(super) struct ManagedMaterials {
    pub(super) path: PathBuf,
    pub(super) digest: String,
    pub(super) enrollment_root: Option<String>,
}

impl ManagedMaterials {
    pub(super) async fn transport_token(&self) -> Result<tunnel_transport::TransportTokenGate> {
        let active_path = self.path.join("transport.token");
        let ring_path = self.path.join(TRANSPORT_RING);
        if exists(&ring_path)? {
            let active = read_regular(&active_path, 46)?;
            let ring = read_regular(&ring_path, TRANSPORT_RING_LIMIT)?;
            return tunnel_transport::TransportTokenGate::from_managed_ring(&active, &ring);
        }
        let token = tunnel_transport::TransportToken::load(&active_path).await?;
        Ok(tunnel_transport::TransportTokenGate::fixed(token))
    }
}

pub(super) struct ManagedDirectory {
    path: PathBuf,
    installation_id: String,
    _lock: File,
}

pub(super) fn verify_recovery(
    path: &Path,
    installation: &str,
    database: &str,
    digest: &str,
) -> Result<ManagedMaterials> {
    ensure_private_directory(path).context("读取恢复数据卷的托管安全目录")?;
    ensure!(
        load_installation(&path.join(INSTALLATION))? == installation,
        "数据库与数据卷实例标识不一致，请恢复原数据卷"
    );
    ensure!(
        load_installation(&path.join(DATABASE_BINDING))? == database,
        "数据卷绑定到其他数据库，请检查数据库连接和数据卷"
    );
    let materials =
        generation::published_generation(path, digest)?.unwrap_or_else(|| path.join(MATERIALS));
    let materials = read_materials(&materials).context("校验恢复数据卷材料")?;
    ensure!(
        materials.digest == digest,
        "托管安全材料与数据库登记不一致，请恢复同一代次"
    );
    Ok(materials)
}

impl ManagedDirectory {
    /// 已登记数据库只接收原目录，首次启动则建立独立目录和随机实例标识
    pub(super) fn open(path: PathBuf, expected: Option<&str>) -> Result<Self> {
        if expected.is_none() {
            fs::create_dir_all(path.parent().context("数据目录无效")?)?;
            if !exists(&path)? {
                match create_private_directory(&path) {
                    Ok(()) => sync_directory(path.parent().context("数据目录无效")?)?,
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error).context("创建托管安全目录"),
                }
            }
        }
        ensure_private_directory(&path).context("打开托管安全目录，请检查原数据卷")?;
        let lock = lock_directory(&path)?;
        let installation = path.join(INSTALLATION);
        let materials = path.join(MATERIALS);
        let installation_id = if let Some(expected) = expected {
            let installation_id = load_installation(&installation)?;
            ensure!(
                installation_id == expected,
                "数据库与数据卷实例标识不一致，请恢复原数据卷"
            );
            installation_id
        } else {
            ensure!(
                !exists(&materials)? && !exists(&path.join(DATABASE_BINDING))?,
                "当前数据库未登记数据卷上的托管安全材料，请检查数据库与数据卷"
            );
            if exists(&installation)? {
                load_installation(&installation)?
            } else {
                let installation_id = pki::random_secret();
                publish_id(&path, &installation, INSTALLATION_TEMP, &installation_id)?;
                installation_id
            }
        };
        Ok(Self {
            path,
            installation_id,
            _lock: lock,
        })
    }

    pub(super) fn installation_id(&self) -> &str {
        &self.installation_id
    }

    pub(super) fn material_path(&self) -> PathBuf {
        self.path.join(MATERIALS)
    }

    /// 数据库独立分配绑定标识，防止未完成的卷被多个数据库接续
    pub(super) fn bind_database(&self, expected: &str, published: bool) -> Result<()> {
        let binding = self.path.join(DATABASE_BINDING);
        if exists(&binding)? {
            ensure!(
                load_installation(&binding)? == expected,
                "数据卷绑定到其他数据库，请检查数据库连接和数据卷"
            );
        } else {
            ensure!(
                !published && !exists(&self.material_path())?,
                "已发布材料缺少数据库绑定标识，请恢复原数据卷"
            );
            publish_id(&self.path, &binding, DATABASE_BINDING_TEMP, expected)?;
        }
        Ok(())
    }

    /// 先在固定的未发布目录写全并同步，随后原子发布整组材料
    pub(super) fn materials(
        &self,
        expected_digest: Option<&str>,
        seed: Option<Seed>,
    ) -> Result<ManagedMaterials> {
        if let Some(digest) = expected_digest
            && let Some(path) = self.published_generation(digest)?
        {
            let materials = read_materials(&path).context("校验托管轮换代次")?;
            ensure!(
                materials.digest == digest,
                "托管安全材料与数据库登记不一致，请恢复同一代次"
            );
            return Ok(materials);
        }
        let materials = self.material_path();
        if !exists(&materials)? {
            ensure!(
                expected_digest.is_none(),
                "数据库已登记的托管安全材料缺失，请恢复同一代次"
            );
            self.publish(
                &materials,
                seed.context("首次托管安装缺少已验证的 PKI 材料")?,
            )?;
        }
        let materials = read_materials(&materials).context("校验托管安全材料，请检查原代次")?;
        ensure!(
            expected_digest.is_none_or(|expected| expected == materials.digest),
            "托管安全材料与数据库登记不一致，请恢复同一代次"
        );
        Ok(materials)
    }

    fn publish(&self, materials: &Path, seed: Seed) -> Result<()> {
        let stage = self.path.join(MATERIALS_TEMP);
        if exists(&stage)? {
            // 仅回收尚未发布的固定子目录；数据库登记的代次始终保留
            ensure_private_directory(&stage)?;
            fs::remove_dir_all(&stage).context("清理上次未发布的托管安全材料")?;
        }
        create_private_directory(&stage)?;
        let online = stage.join("pki");
        create_private_directory(&online)?;
        seed.write(&online)?;
        let token = Zeroizing::new(pki::random_secret());
        pki::write_new(&stage.join("transport.token"), token.as_bytes())?;
        let notification_key = Zeroizing::new(pki::random_secret());
        let ring = Zeroizing::new(format!(
            r#"{{"active":"initial","keys":{{"initial":"{}"}}}}"#,
            notification_key.as_str()
        ));
        pki::write_new(&stage.join("notification-keys.json"), ring.as_bytes())?;
        sync_directory(&online)?;
        sync_directory(&stage)?;
        fs::rename(&stage, materials).context("发布托管安全材料")?;
        sync_directory(&self.path)
    }
}

fn publish_id(dir: &Path, path: &Path, temporary: &str, value: &str) -> Result<()> {
    let temporary = dir.join(temporary);
    if exists(&temporary)? {
        fs::remove_file(&temporary)?;
    }
    pki::write_new(&temporary, value.as_bytes())?;
    fs::rename(&temporary, path)?;
    sync_directory(dir)
}

fn lock_directory(path: &Path) -> Result<File> {
    let path = path.join("bootstrap.lock");
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options.open(path).context("打开托管目录初始化锁")?;
    lock.try_lock().context("托管安全目录正由其他进程初始化")?;
    Ok(lock)
}

fn load_installation(path: &Path) -> Result<String> {
    let value = read_regular(path, 43).context("读取数据卷实例标识，请检查原数据卷")?;
    ensure!(valid_digest(&value), "数据卷实例标识无效");
    Ok(std::str::from_utf8(&value)?.to_owned())
}

fn valid_digest(value: &[u8]) -> bool {
    value.len() == 43
        && value
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn read_materials(path: &Path) -> Result<ManagedMaterials> {
    ensure_private_directory(path)?;
    ensure!(
        fs::symlink_metadata(path.join("pki"))?.is_dir(),
        "签发目录必须为普通目录"
    );
    let mut digests = String::new();
    // 指纹只覆盖在线材料，允许将隔离的离线根目录移到线下保管
    for (name, limit) in FINGERPRINT_FILES {
        let bytes = read_regular(&path.join(name), limit)?;
        digests.push_str(&pki::fingerprint(&bytes));
    }
    let ring_path = path.join(TRANSPORT_RING);
    if exists(&ring_path)? {
        let bytes = read_regular(&ring_path, TRANSPORT_RING_LIMIT)?;
        // 历史卷没有口令环，保留既有指纹，新增代次绑定整份口令环配置。
        digests.push_str(&pki::fingerprint(b"managed-transport-ring"));
        digests.push_str(&pki::fingerprint(&bytes));
    }
    // 历史卷沿用已登记的指纹；新卷的报名根也纳入校验，缺失或替换均导致校验失败
    let enrollment_path = path.join(ENROLLMENT_ROOT);
    let enrollment_root = if exists(&enrollment_path)? {
        let pem = read_regular(&enrollment_path, 64 * 1024)?;
        digests.push_str(&pki::fingerprint(&pem));
        Some(std::str::from_utf8(&pem)?.to_owned())
    } else {
        None
    };
    Ok(ManagedMaterials {
        path: path.to_owned(),
        digest: pki::fingerprint(digests.as_bytes()),
        enrollment_root,
    })
}

fn read_regular(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "托管材料必须为普通文件"
    );
    let file = File::open(path)?;
    let mut content = Zeroizing::new(Vec::new());
    file.take(limit + 1).read_to_end(&mut content)?;
    ensure!(content.len() as u64 <= limit, "托管材料超出允许的文件大小");
    Ok(content)
}

fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn create_private_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        DirBuilder::new().create(path)
    }
}

fn ensure_private_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(metadata.is_dir(), "托管安全材料目录必须为普通目录");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "托管安全目录只能由服务账号访问"
        );
    }
    Ok(())
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
