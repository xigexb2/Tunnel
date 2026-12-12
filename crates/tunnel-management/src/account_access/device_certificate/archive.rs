//! 将下发的客户端 PEM 文件打包为小型 ZIP 附件。

use anyhow::{Result, ensure};
use axum::body::Bytes;
use tunnel_storage::ClientCertificateBundle;
use zeroize::Zeroizing;

use crate::mqtt_deployment::DeploymentFiles;

const LOCAL_HEADER_SIZE: usize = 30;
const DIRECTORY_HEADER_SIZE: usize = 46;
const END_RECORD_SIZE: usize = 22;
const ZIP_VERSION: u16 = 20;
const DOS_DATE: u16 = 0x0021;
const PRIVATE_FILE_MODE: u32 = 0o100600 << 16;

struct Archive(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for Archive {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

pub(super) fn encode(bundle: &ClientCertificateBundle, extra: &DeploymentFiles) -> Result<Bytes> {
    let entries = [
        ("client.pem", bundle.chain.as_bytes()),
        ("client.key", bundle.key.as_slice()),
        ("tunnel-ca.pem", bundle.tunnel_ca.as_bytes()),
    ];
    let entries = entries
        .into_iter()
        .chain(extra.iter().map(|(name, data)| (*name, data.as_slice())));
    encode_entries(entries)
}

/// 以相对路径写入指定部署材料，统一使用仅当前用户可读写的权限。
pub(crate) fn encode_entries<'a>(
    entries: impl Iterator<Item = (&'a str, &'a [u8])> + Clone,
) -> Result<Bytes> {
    let file_count = u16::try_from(entries.clone().count())?;
    let mut directory_size = 0u32;
    let mut capacity = END_RECORD_SIZE as u64;
    for (name, data) in entries.clone() {
        let name_len = u16::try_from(name.len())?;
        let data_len = u32::try_from(data.len())?;
        let directory_entry_size = u32::from(name_len) + DIRECTORY_HEADER_SIZE as u32;
        directory_size += directory_entry_size;
        capacity += u64::from(data_len)
            + u64::from(name_len)
            + LOCAL_HEADER_SIZE as u64
            + u64::from(directory_entry_size);
    }
    ensure!(
        capacity < u64::from(u32::MAX),
        "客户端证书 ZIP 超出大小上限"
    );
    let mut zip = Zeroizing::new(Vec::with_capacity(usize::try_from(capacity)?));
    let mut directory = Vec::with_capacity(directory_size as usize);

    for (name, data) in entries {
        let offset = u32::try_from(zip.len())?;
        let size = u32::try_from(data.len())?;
        let name_len = u16::try_from(name.len())?;
        let crc = crc32fast::hash(data);

        zip.extend_from_slice(b"PK\x03\x04");
        let common_header_start = zip.len();
        zip.extend_from_slice(&ZIP_VERSION.to_le_bytes());
        zip.extend_from_slice(&[0; 6]); // 通用标志、存储方式与修改时间。
        zip.extend_from_slice(&DOS_DATE.to_le_bytes());
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&size.to_le_bytes());
        zip.extend_from_slice(&size.to_le_bytes());
        zip.extend_from_slice(&name_len.to_le_bytes());
        zip.extend_from_slice(&[0; 2]); // 扩展字段长度。

        directory.extend_from_slice(b"PK\x01\x02");
        directory.extend_from_slice(&(0x0300 | ZIP_VERSION).to_le_bytes()); // Unix 文件属性。
        directory.extend_from_slice(&zip[common_header_start..]);
        directory.extend_from_slice(&[0; 6]); // 注释长度、磁盘编号与内部属性。
        directory.extend_from_slice(&PRIVATE_FILE_MODE.to_le_bytes());
        directory.extend_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(name.as_bytes());

        zip.extend_from_slice(name.as_bytes());
        zip.extend_from_slice(data);
    }

    let directory_offset = u32::try_from(zip.len())?;
    zip.extend_from_slice(&directory);
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend_from_slice(&[0; 4]); // 当前磁盘和目录所在磁盘编号。
    zip.extend_from_slice(&file_count.to_le_bytes());
    zip.extend_from_slice(&file_count.to_le_bytes());
    zip.extend_from_slice(&directory_size.to_le_bytes());
    zip.extend_from_slice(&directory_offset.to_le_bytes());
    zip.extend_from_slice(&[0; 2]); // ZIP 文件注释长度。

    // HTTP 响应释放最后一份引用后，清理含私钥的内存缓冲区。
    Ok(Bytes::from_owner(Archive(zip)))
}
