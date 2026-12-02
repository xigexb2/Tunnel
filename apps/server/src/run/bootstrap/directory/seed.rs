//! 首次安装可从部署方的根 CA 签发中间 CA，也可导入已签发的在线材料。

use super::{ManagedDirectory, exists, read_regular};
use anyhow::{Context, Result, ensure};
use std::{fs, path::Path};
use tunnel_pki as pki;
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
        root_path: Option<&Path>,
    ) -> Result<Option<Seed>> {
        if expected_digest.is_some() || exists(&self.material_path())? {
            return Ok(None);
        }
        if let Some(root_path) = root_path {
            return Seed::issue(root_path)
                .context("签发首次安装的中间 CA")
                .map(Some);
        }
        let path = path.context("首次托管安装须提供 --managed-root-ca 或 --managed-pki-seed")?;
        Seed::load(path).context("校验首次安装 PKI 材料").map(Some)
    }
}

impl Seed {
    fn issue(directory: &Path) -> Result<Self> {
        let root = read_pem(&directory.join(ROOT), ROOT_LIMIT, "CERTIFICATE", 1)
            .context("读取部署根证书 root.pem")?;
        let key_path = directory.join("root.key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = fs::symlink_metadata(&key_path).context("读取部署根私钥文件信息")?;
            ensure!(
                metadata.permissions().mode() & 0o077 == 0,
                "部署根私钥文件仅允许所有者访问"
            );
        }
        let key =
            read_pem(&key_path, 8 * 1024, "PRIVATE KEY", 1).context("读取部署根私钥 root.key")?;
        let issued =
            pki::issue_intermediate(std::str::from_utf8(&root)?, std::str::from_utf8(&key)?)?;
        let seed = Self {
            root: Zeroizing::new(issued.root.into_bytes()),
            issuer: Zeroizing::new(issued.certificate.into_bytes()),
            key: Zeroizing::new(issued.key.as_bytes().to_vec()),
        };
        seed.validate()?;
        Ok(seed)
    }

    fn load(path: &Path) -> Result<Self> {
        ensure!(
            fs::metadata(path)?.is_dir(),
            "首次安装 PKI 材料路径必须为目录"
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

    fn validate(&self) -> Result<()> {
        let issuer = pki::Issuer::from_pem(
            std::str::from_utf8(&self.root)?,
            std::str::from_utf8(&self.issuer)?.to_owned(),
            std::str::from_utf8(&self.key)?.to_owned(),
        )?;
        ensure!(
            issuer.expires_at() >= pki::now() + 3600,
            "中间 CA 剩余有效期不足一小时"
        );
        Ok(())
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
