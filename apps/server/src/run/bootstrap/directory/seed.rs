//! 首次安装只接收部署方已经签署的在线材料。

use super::{ManagedDirectory, exists, read_regular};
use anyhow::{Context, Result, ensure};
use std::{fs, path::Path};
use tunnel_pki as pki;
use zeroize::Zeroizing;

const ROOT: &str = "root.pem";
const ISSUER: &str = "issuer.pem";
const KEY: &str = "issuer.key";
const ENROLLMENT: &str = "enrollment-root.pem";
const ROOT_LIMIT: u64 = 64 * 1024;

pub(in crate::run::bootstrap) struct Seed {
    root: Zeroizing<Vec<u8>>,
    issuer: Zeroizing<Vec<u8>>,
    key: Zeroizing<Vec<u8>>,
    enrollment: Option<Zeroizing<Vec<u8>>>,
}

impl ManagedDirectory {
    pub(in crate::run::bootstrap) fn prepare_seed(
        &self,
        expected_digest: Option<&str>,
        path: Option<&Path>,
        enroll: bool,
        external_enrollment: Option<&str>,
    ) -> Result<Option<Seed>> {
        if expected_digest.is_some() || exists(&self.material_path())? {
            return Ok(None);
        }
        let path =
            path.context("首次托管安装须通过 --managed-pki-seed 提供部署方已签的 PKI 材料")?;
        Seed::load(path, enroll, external_enrollment)
            .context("校验首次安装 PKI 材料")
            .map(Some)
    }
}

impl Seed {
    fn load(path: &Path, enroll: bool, external_enrollment: Option<&str>) -> Result<Self> {
        ensure!(
            fs::metadata(path)?.is_dir(),
            "首次安装 PKI 材料路径必须为目录"
        );
        let enrollment_path = path.join(ENROLLMENT);
        let enrollment = exists(&enrollment_path)?
            .then(|| read_pem(&enrollment_path, ROOT_LIMIT, "CERTIFICATE", 2))
            .transpose()?;
        let seed = Self {
            root: read_pem(&path.join(ROOT), ROOT_LIMIT, "CERTIFICATE", 2)
                .context("读取 root.pem")?,
            issuer: read_pem(&path.join(ISSUER), 32 * 1024, "CERTIFICATE", 1)
                .context("读取 issuer.pem")?,
            key: read_pem(&path.join(KEY), 8 * 1024, "PRIVATE KEY", 1)
                .context("读取 issuer.key")?,
            enrollment,
        };
        let root = std::str::from_utf8(&seed.root)?;
        let issuer = pki::Issuer::from_pem(
            root,
            std::str::from_utf8(&seed.issuer)?.to_owned(),
            std::str::from_utf8(&seed.key)?.to_owned(),
        )?;
        ensure!(
            issuer.expires_at() >= pki::now() + 3600,
            "中间 CA 剩余有效期不足一小时"
        );
        if let Some(enrollment) = &seed.enrollment {
            issuer.verify_enrollment_roots(root, std::str::from_utf8(enrollment)?)?;
        }
        if let Some(external) = external_enrollment {
            issuer.verify_enrollment_roots(root, external)?;
        }
        ensure!(
            !enroll || seed.enrollment.is_some() || external_enrollment.is_some(),
            "启用报名入口须提供独立报名根，使用 enrollment-root.pem 或 --enrollment-client-ca"
        );
        Ok(seed)
    }

    pub(super) fn write(&self, directory: &Path) -> Result<()> {
        pki::write_new(&directory.join(ROOT), &self.root)?;
        pki::write_new(&directory.join(ISSUER), &self.issuer)?;
        pki::write_new(&directory.join(KEY), &self.key)?;
        if let Some(enrollment) = &self.enrollment {
            pki::write_new(&directory.join(ENROLLMENT), enrollment)?;
        }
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
