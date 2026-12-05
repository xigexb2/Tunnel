//! 设备 key 由与传输口令独立的部署密钥加密。

use crate::secret_storage::{default_path, exists, sync_directory};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
};
use tunnel_storage::DeviceKeyCipher;
use zeroize::Zeroizing;

const FILENAME: &str = "device-key.secret";
const ENCODED_LENGTH: usize = 43;

/// 从指定文件读取设备密钥封装器，允许初始化时按需生成默认密钥
pub(crate) async fn load(
    data: &Path,
    configured: Option<PathBuf>,
    create: bool,
) -> Result<DeviceKeyCipher> {
    let generated = configured.is_none() && create;
    let data = data.to_owned();
    tokio::task::spawn_blocking(move || {
        let path = match configured {
            Some(path) => path,
            None => default_path(&data, FILENAME, create)?,
        };
        if generated && !exists(&path)? {
            initialize(&path)?;
        }
        read(&path).with_context(|| format!("读取设备 key 加密文件 {}", path.display()))
    })
    .await?
}

fn initialize(path: &Path) -> Result<()> {
    let directory = path.parent().context("设备 key 加密文件缺少父目录")?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options.open(directory.join(".device-key.secret.lock"))?;
    lock.try_lock().context("设备 key 加密文件正在初始化")?;
    if exists(path)? {
        return Ok(());
    }
    let pending = directory.join(".device-key.secret.pending");
    match fs::remove_file(&pending) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let secret = Zeroizing::new(tunnel_pki::random_secret());
    tunnel_pki::write_new(&pending, secret.as_bytes())?;
    fs::rename(pending, path).context("发布设备 key 加密文件")?;
    sync_directory(directory)
}

fn read(path: &Path) -> Result<DeviceKeyCipher> {
    ensure!(fs::symlink_metadata(path)?.is_file(), "须使用普通文件");
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "须使用普通文件");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "文件只能由所有者访问"
        );
    }
    let mut encoded = Zeroizing::new(Vec::new());
    file.take((ENCODED_LENGTH + 3) as u64)
        .read_to_end(&mut encoded)?;
    let bytes = encoded
        .strip_suffix(b"\r\n")
        .or_else(|| encoded.strip_suffix(b"\n"))
        .unwrap_or(&encoded);
    let mut decoded = Zeroizing::new([0; 33]);
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    ensure!(
        bytes.len() == ENCODED_LENGTH
            && URL_SAFE_NO_PAD.decode_slice(bytes, decoded.as_mut()).ok() == Some(32),
        "加密文件必须保存 32 字节随机值的无填充 Base64URL 编码"
    );
    DeviceKeyCipher::new(&decoded[..32])
}
