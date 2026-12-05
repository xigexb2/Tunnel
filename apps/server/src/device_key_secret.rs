//! 设备凭据使用数据库内独立生成的包装密钥

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{fs::File, io::Read, path::Path};
use tunnel_storage::{DEVICE_KEY_SECRET, Database, DeviceKeyCipher};
use zeroize::Zeroizing;

const KEY_BYTES: usize = 32;
const ENCODED_LENGTH: usize = 43;

/// 首次初始化时导入部署方的密钥，未指定则生成新密钥
pub(crate) fn initial(path: Option<&Path>) -> Result<Zeroizing<[u8; KEY_BYTES]>> {
    let mut encoded = Zeroizing::new(String::new());
    if let Some(path) = path {
        ensure!(path.symlink_metadata()?.is_file(), "设备密钥须使用普通文件");
        let file = File::open(path).context("打开设备密钥文件")?;
        let metadata = file.metadata()?;
        ensure!(metadata.is_file(), "设备密钥须使用普通文件");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                metadata.permissions().mode() & 0o077 == 0,
                "设备密钥仅允许所有者访问"
            );
        }
        file.take((ENCODED_LENGTH + 3) as u64)
            .read_to_string(&mut encoded)?;
    } else {
        *encoded = tunnel_pki::random_secret();
    }
    let value = encoded
        .strip_suffix("\r\n")
        .or_else(|| encoded.strip_suffix('\n'))
        .unwrap_or(&encoded);
    let mut decoded = Zeroizing::new([0; KEY_BYTES + 1]);
    ensure!(
        value.len() == ENCODED_LENGTH
            && URL_SAFE_NO_PAD.decode_slice(value, decoded.as_mut()).ok() == Some(KEY_BYTES),
        "设备密钥必须保存 32 字节随机值的无填充 Base64URL 编码"
    );
    let mut key = Zeroizing::new([0; KEY_BYTES]);
    key.copy_from_slice(&decoded[..KEY_BYTES]);
    Ok(key)
}

/// 从安装事务写入的记录取得设备凭据包装器，缺失时停止启动
pub(crate) async fn load(database: &Database) -> Result<DeviceKeyCipher> {
    let (namespace, key) = DEVICE_KEY_SECRET;
    let stored = Zeroizing::new(
        database
            .runtime_value(namespace, key)
            .await?
            .context("数据库缺少已登记的设备包装密钥")?,
    );
    from_stored(&stored)
}

/// 从数据库原始密钥字节重建设备凭据包装器
pub(crate) fn from_stored(key: &[u8]) -> Result<DeviceKeyCipher> {
    DeviceKeyCipher::new(key)
}
