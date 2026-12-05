//! 使用本机独立密钥认证并加密备份索引，恢复数据卷时继续使用同一密钥。

use crate::secret_storage::{exists, sync_directory};
use anyhow::{Context, Result, anyhow, ensure};
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::{ambient_authority, fs::Dir};
use std::{fs, io::Read, path::Path};
use zeroize::{Zeroize, Zeroizing};

const CATALOG: &str = "catalog.sealed";
const KEY_NAME: &str = "catalog.key";
const FORMAT: &[u8] = b"tunnel-backup-catalog-v1";
const LIMIT: usize = 16 * 1024 * 1024;
const OVERHEAD: usize = FORMAT.len() + 12 + 16;

/// 验证备份目录的持久化索引并返回需要自动清零的明文数据
pub(super) fn load(root: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if !exists(&root.join(CATALOG))? {
        ensure!(
            !exists(&root.join("catalog.json"))?,
            "检测到旧备份索引格式，请使用当前版本的备份目录"
        );
        return Ok(None);
    }
    let directory = Dir::open_ambient_dir(root, ambient_authority())?;
    let mut envelope = read(&directory, CATALOG, LIMIT + OVERHEAD)?;
    ensure!(envelope.starts_with(FORMAT), "备份索引格式无效");
    let key = cipher(&directory)?;
    let (nonce, ciphertext) = envelope
        .get_mut(FORMAT.len()..)
        .and_then(|payload| payload.split_at_mut_checked(12))
        .context("备份索引密文长度无效")?;
    let nonce =
        Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow!("备份索引随机数无效"))?;
    let length = key
        .open_in_place(nonce, Aad::from(FORMAT), ciphertext)
        .map_err(|_| anyhow!("备份索引认证失败"))?
        .len();
    let header_length = FORMAT.len() + 12;
    envelope.copy_within(header_length..header_length + length, 0);
    envelope[length..].zeroize();
    envelope.truncate(length);
    Ok(Some(envelope))
}

/// 以卷内密钥加密并原子发布备份索引，落盘失败时保留原索引
pub(super) fn save(root: &Path, mut payload: Zeroizing<Vec<u8>>) -> Result<()> {
    ensure!(payload.len() <= LIMIT, "备份目录索引超过上限");
    let directory = Dir::open_ambient_dir(root, ambient_authority())?;
    if !exists(&root.join(KEY_NAME))? {
        ensure!(!exists(&root.join(CATALOG))?, "现有备份索引缺少加密密钥");
        let mut key = Zeroizing::new([0; 32]);
        random(key.as_mut())?;
        publish(root, ".catalog-key.tmp", KEY_NAME, key.as_ref())?;
    }
    let mut nonce = [0; 12];
    random(&mut nonce)?;
    cipher(&directory)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(FORMAT),
            &mut *payload,
        )
        .map_err(|_| anyhow!("加密备份索引失败"))?;
    let mut envelope = Zeroizing::new(Vec::with_capacity(
        FORMAT.len() + nonce.len() + payload.len(),
    ));
    envelope.extend_from_slice(FORMAT);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&payload);
    publish(root, ".catalog-sealed.tmp", CATALOG, &envelope)
}

fn cipher(directory: &Dir) -> Result<LessSafeKey> {
    let key = read(directory, KEY_NAME, 32).context("读取备份索引密钥")?;
    let key = UnboundKey::new(&AES_256_GCM, &key).map_err(|_| anyhow!("备份索引密钥长度无效"))?;
    Ok(LessSafeKey::new(key))
}

fn random(bytes: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(bytes)
        .map_err(|_| anyhow!("生成备份索引加密随机数失败"))
}

fn read(directory: &Dir, name: &str, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = directory.open_with(name, &options)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= limit as u64,
        "备份索引文件或密钥无效"
    );
    #[cfg(unix)]
    {
        use cap_std::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "备份索引文件和密钥必须由服务账号独占"
        );
    }
    let mut payload = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    file.take(limit as u64 + 1).read_to_end(&mut payload)?;
    ensure!(payload.len() <= limit, "备份索引文件超过上限");
    Ok(payload)
}

fn publish(root: &Path, temporary: &str, destination: &str, payload: &[u8]) -> Result<()> {
    let staged = root.join(temporary);
    if exists(&staged)? {
        fs::remove_file(&staged)?;
    }
    tunnel_pki::write_new(&staged, payload)?;
    fs::rename(staged, root.join(destination))?;
    sync_directory(root)
}
