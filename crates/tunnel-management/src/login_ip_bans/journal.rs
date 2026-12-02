//! 追加固定长度记录，定期以有效记录原子替换日志。

use super::{Entries, LoginIpBan, MAX_LOGIN_BAN_CAPACITY};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Seek, SeekFrom, Write},
    net::{IpAddr, Ipv6Addr},
    path::{Path, PathBuf},
};

const FILE: &str = "login-ip-bans.v1";
const STAGING: &str = "login-ip-bans.v1.tmp";
const PAYLOAD_BYTES: usize = 40;
const RECORD_BYTES: usize = 48;

pub(super) struct Journal {
    dir: PathBuf,
    records: usize,
}

impl Journal {
    pub(super) fn open(dir: &Path, capacity: usize) -> Result<(Self, Entries)> {
        let file = match File::open(dir.join(FILE)) {
            Ok(file) => Some(file),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(error).context("打开管理入口 IP 封禁日志"),
        };
        let max_bytes = 2 * MAX_LOGIN_BAN_CAPACITY * RECORD_BYTES;
        let mut bytes = Vec::new();
        if let Some(file) = file {
            file.take((max_bytes + 1) as u64)
                .read_to_end(&mut bytes)
                .context("读取管理入口 IP 封禁日志")?;
        }
        ensure!(bytes.len() <= max_bytes, "管理入口 IP 封禁日志超过上限");
        let mut entries = Entries::new(capacity);
        let mut records = 0;
        let (complete_records, _) = bytes.as_chunks::<RECORD_BYTES>();
        let mut chunks = complete_records.iter().peekable();
        // 下次追加会清除损坏的尾部，避免将断电中的部分记录作为有效封禁。
        while let Some(record) = chunks.next() {
            let (payload, checksum) = record.split_at(PAYLOAD_BYTES);
            if checksum != &Sha256::digest(payload)[..8] {
                ensure!(chunks.peek().is_none(), "管理入口 IP 封禁日志校验失败");
                break;
            }
            let address = Ipv6Addr::from(<[u8; 16]>::try_from(&payload[..16])?);
            let locked_at = decode_time(&payload[16..24])?;
            let expires_at = decode_time(&payload[24..32])?;
            ensure!(expires_at > locked_at, "管理入口 IP 封禁日志时间无效");
            entries.purge(decode_time(&payload[32..])?);
            entries.insert(LoginIpBan {
                ip: IpAddr::V6(address).to_canonical(),
                locked_at,
                expires_at,
            });
            records += 1;
        }
        let journal = Self {
            dir: dir.to_owned(),
            records,
        };
        Ok((journal, entries))
    }

    pub(super) fn needs_compaction(&self, capacity: usize) -> bool {
        self.records >= 2 * capacity
    }

    pub(super) fn replace(
        &mut self,
        active: impl ExactSizeIterator<Item = LoginIpBan>,
    ) -> Result<()> {
        let records = active.len();
        let mut bytes = Vec::with_capacity(records * RECORD_BYTES);
        for ban in active {
            // 快照在生成时已剔除过期项，重放时直接恢复记录与顺序。
            bytes.extend_from_slice(&encode(ban, 0));
        }
        let staging = self.dir.join(STAGING);
        match fs::remove_file(&staging) {
            Ok(()) => (),
            Err(error) if error.kind() == ErrorKind::NotFound => (),
            Err(error) => return Err(error).context("清理 IP 封禁日志暂存文件"),
        }
        tunnel_pki::write_new(&staging, &bytes).context("同步替换后的 IP 封禁日志")?;
        fs::rename(staging, self.dir.join(FILE)).context("替换 IP 封禁日志")?;
        self.records = records;
        if let Err(error) = sync_dir(&self.dir) {
            tracing::warn!(%error, "IP 封禁日志目录同步失败");
        }
        Ok(())
    }

    pub(super) fn append(&mut self, ban: LoginIpBan) -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(self.dir.join(FILE))
            .context("打开 IP 封禁日志")?;
        let offset = (self.records * RECORD_BYTES) as u64;
        let length = file.metadata()?.len();
        ensure!(length >= offset, "管理入口 IP 封禁日志被截断");
        if length != offset {
            file.set_len(offset)
                .context("截断未完成的 IP 封禁日志尾部")?;
        }
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&encode(ban, ban.locked_at))
            .context("写入 IP 封禁记录")?;
        file.sync_all().context("同步 IP 封禁记录")?;
        if self.records == 0 {
            sync_dir(&self.dir).context("同步 IP 封禁日志目录")?;
        }
        self.records += 1;
        Ok(())
    }
}

fn encode(ban: LoginIpBan, purge_at: u64) -> [u8; RECORD_BYTES] {
    let address = match ban.ip {
        IpAddr::V4(address) => address.to_ipv6_mapped(),
        IpAddr::V6(address) => address,
    };
    let mut record = [0; RECORD_BYTES];
    record[..16].copy_from_slice(&address.octets());
    record[16..24].copy_from_slice(&ban.locked_at.to_be_bytes());
    record[24..32].copy_from_slice(&ban.expires_at.to_be_bytes());
    record[32..PAYLOAD_BYTES].copy_from_slice(&purge_at.to_be_bytes());
    let checksum = Sha256::digest(&record[..PAYLOAD_BYTES]);
    record[PAYLOAD_BYTES..].copy_from_slice(&checksum[..8]);
    record
}

fn decode_time(bytes: &[u8]) -> Result<u64> {
    Ok(u64::from_be_bytes(bytes.try_into()?))
}

fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}
