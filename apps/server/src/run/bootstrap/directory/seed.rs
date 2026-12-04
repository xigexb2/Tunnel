//! 首次安装可从部署方的根 CA 签发中间 CA，也可导入已签发的在线材料。

use super::{ManagedDirectory, exists, read_regular};
use anyhow::{Context, Result, ensure};
use std::{fs, path::Path};
use tunnel_pki::{self as pki, RootCaFiles};
use zeroize::Zeroizing;

const ROOT: &str = "root.pem";
const ISSUER: &str = "issuer.pem";
const KEY: &str = "issuer.key";
const ROOT_LIMIT: u64 = 64 * 1024;

pub(in crate::run::bootstrap) struct Seed {
    root: Zeroizing<Vec<u8>>,
    issuer: Zeroizing<Vec<u8>>,
    key: Zeroizing<Vec<u8>>,
}

impl ManagedDirectory {
    pub(in crate::run::bootstrap) fn prepare_seed(
        &self,
        expected_digest: Option<&str>,
        path: Option<&Path>,
        root: &RootCaFiles,
    ) -> Result<Option<Seed>> {
        if expected_digest.is_some() || exists(&self.material_path())? {
            return Ok(None);
        }
        match path {
            Some(path) => Seed::load(path).context("校验首次安装 PKI 材料"),
            None => Seed::issue(root).context("生成首次安装的 Tunnel CA 证书"),
        }
        .map(Some)
    }
}

impl Seed {
    fn issue(paths: &RootCaFiles) -> Result<Self> {
        let issued = paths.issue()?;
        let seed = Self {
            root: Zeroizing::new(issued.root.into_bytes()),
            issuer: Zeroizing::new(issued.certificate.into_bytes()),
            key: Zeroizing::new(issued.key.as_bytes().to_vec()),
        };
        seed.validate()?;
        Ok(seed)
    }

    pub(super) fn load(path: &Path) -> Result<Self> {
        ensure!(
            fs::symlink_metadata(path)?.is_dir(),
            "PKI 材料路径必须为普通目录"
        );
        let seed = Self {
            root: read_pem(&path.join(ROOT), ROOT_LIMIT, "CERTIFICATE", 2)
                .context("读取 root.pem")?,
            issuer: read_pem(&path.join(ISSUER), 32 * 1024, "CERTIFICATE", 1)
                .context("读取 issuer.pem")?,
            key: read_pem(&path.join(KEY), 8 * 1024, "PRIVATE KEY", 1)
                .context("读取 issuer.key")?,
        };
        seed.validate()?;
        Ok(seed)
    }

    fn validate(&self) -> Result<pki::Issuer> {
        let issuer = pki::Issuer::from_pem(
            std::str::from_utf8(&self.root)?,
            std::str::from_utf8(&self.issuer)?.to_owned(),
            std::str::from_utf8(&self.key)?.to_owned(),
        )?;
        ensure!(
            issuer.expires_at() >= pki::now() + 3600,
            "中间 CA 剩余有效期不足一小时"
        );
        Ok(issuer)
    }

    pub(super) fn verify_gateway(&self, host: &str) -> Result<()> {
        let issuer = self.validate()?;
        let root = std::str::from_utf8(&self.root)?;
        pki::verify_server(root, host, &issuer.server(host)?)?;
        Ok(())
    }

    pub(super) fn matches(&self, directory: &Path) -> Result<bool> {
        Ok(
            read_regular(&directory.join(ROOT), ROOT_LIMIT)?.as_slice() == self.root.as_slice()
                && read_regular(&directory.join(ISSUER), 32 * 1024)?.as_slice()
                    == self.issuer.as_slice()
                && read_regular(&directory.join(KEY), 8 * 1024)?.as_slice() == self.key.as_slice(),
        )
    }

    pub(super) fn trust_fingerprint(&self) -> (String, String) {
        (pki::fingerprint(&self.root), pki::fingerprint(&self.issuer))
    }

    pub(super) fn write(&self, directory: &Path) -> Result<()> {
        pki::write_new(&directory.join(ROOT), &self.root)?;
        pki::write_new(&directory.join(ISSUER), &self.issuer)?;
        pki::write_new(&directory.join(KEY), &self.key)?;
        Ok(())
    }
}

/// 只导入预期的 PEM 块，避免将混在公开证书文件里的根私钥写入数据卷。
fn read_pem(path: &Path, limit: u64, label: &str, max_blocks: usize) -> Result<Zeroizing<Vec<u8>>> {
    let input = read_regular(path, limit)?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut inside = false;
    let mut blocks = 0;
    for line in std::str::from_utf8(&input)?.lines().map(str::trim) {
        if line.is_empty() {
            continue;
        }
        if !inside && line == begin {
            inside = true;
        } else if inside && line == end {
            inside = false;
            blocks += 1;
        } else {
            ensure!(
                inside
                    && line.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')
                    }),
                "部署文件含意外的 PEM 内容"
            );
        }
    }
    ensure!(
        !inside && (1..=max_blocks).contains(&blocks),
        "部署文件 PEM 数量或结束标记无效"
    );
    Ok(input)
}
