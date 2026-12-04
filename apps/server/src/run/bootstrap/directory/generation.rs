//! 发布的材料目录不可变，选择权由数据库代次指针提供

use super::{
    FINGERPRINT_FILES, ManagedDirectory, ManagedMaterials, Seed, TRANSPORT_RING,
    TRANSPORT_RING_LIMIT, create_private_directory, ensure_private_directory, exists,
    load_installation, publish_id, read_materials, read_regular, sync_directory, valid_digest,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};
use tunnel_management::{ManagedMaterialPublisher, ManagedReplacement};
use tunnel_pki as pki;

mod keyring;
mod transport_token;

const GENERATIONS: &str = "generations";

enum Replacement<'a> {
    Runtime(ManagedReplacement<'a>),
    PkiMigration(&'a Seed),
}

pub(super) fn published_generation(volume: &Path, digest: &str) -> Result<Option<PathBuf>> {
    ensure!(valid_digest(digest.as_bytes()), "数据库登记的材料代次无效");
    let generations = volume.join(GENERATIONS);
    if !exists(&generations)? {
        return Ok(None);
    }
    ensure_private_directory(&generations)?;
    let path = generations.join(digest);
    Ok(exists(&path)?.then_some(path))
}

pub(in crate::run) struct Publisher {
    volume: PathBuf,
    installation: String,
    database_nonce: String,
    digest: String,
}

impl Publisher {
    pub(in crate::run) fn new(
        directory: &ManagedDirectory,
        database_nonce: String,
        digest: String,
    ) -> Self {
        Self {
            volume: directory.path.clone(),
            installation: directory.installation_id.clone(),
            database_nonce,
            digest,
        }
    }
}

impl ManagedMaterialPublisher for Publisher {
    fn installation_id(&self) -> &str {
        &self.installation
    }

    fn database_nonce(&self) -> &str {
        &self.database_nonce
    }

    fn active_digest(&self) -> &str {
        &self.digest
    }

    fn resume(&self, operation: &str) -> Result<Option<String>> {
        let directory = ManagedDirectory::open(self.volume.clone(), Some(&self.installation))?;
        directory.bind_database(&self.database_nonce, true)?;
        directory.resume_generation(operation, &self.digest)
    }

    fn stage(&self, operation: &str, replacement: ManagedReplacement<'_>) -> Result<String> {
        let directory = ManagedDirectory::open(self.volume.clone(), Some(&self.installation))?;
        directory.bind_database(&self.database_nonce, true)?;
        let current = directory.materials(Some(&self.digest), None)?;
        directory.publish_generation(
            &current.path,
            operation,
            &self.digest,
            Replacement::Runtime(replacement),
        )
    }
}

impl ManagedDirectory {
    pub(super) fn published_generation(&self, digest: &str) -> Result<Option<PathBuf>> {
        published_generation(&self.path, digest)
    }

    pub(in crate::run::bootstrap) fn migrate_pki(
        &self,
        current: ManagedMaterials,
        source: &Path,
        host: &str,
    ) -> Result<ManagedMaterials> {
        let seed = Seed::load(source).context("读取离线签发的后量子 PKI 材料")?;
        seed.verify_gateway(host)?;
        let active = current.path.join("pki");
        if seed.matches(&active)? {
            return Ok(current);
        }
        let active_issuer = read_regular(&active.join("issuer.pem"), 32 * 1024)?;
        let active_issuer = pki::certificates(std::str::from_utf8(&active_issuer)?)?;
        let [active_issuer] = active_issuer.as_slice() else {
            anyhow::bail!("当前托管中间 CA 材料无效");
        };
        ensure!(
            pki::validate_pqc_certificate(active_issuer).is_err(),
            "当前托管 PKI 已进入后量子体系，请通过 CA 轮换替换签发材料"
        );

        // 按基线与候选材料确定操作标识，重试会恢复同一张已落盘回执。
        let (root, issuer) = seed.trust_fingerprint();
        let hash = Sha256::digest(format!("managed-pki:{root}:{issuer}:{}", current.digest));
        let hex = format!("{hash:x}");
        let operation = format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..32],
        );
        let digest = self.publish_generation(
            &current.path,
            &operation,
            &current.digest,
            Replacement::PkiMigration(&seed),
        )?;
        let candidate = self.materials(Some(&digest), None)?;
        ensure!(
            seed.matches(&candidate.path.join("pki"))?,
            "已发布的后量子 PKI 与本次候选不一致"
        );
        Ok(candidate)
    }

    fn publish_generation(
        &self,
        current: &Path,
        operation: &str,
        base_digest: &str,
        replacement: Replacement<'_>,
    ) -> Result<String> {
        if let Some(digest) = self.resume_generation(operation, base_digest)? {
            return Ok(digest);
        }
        validate_operation(operation)?;
        let generations = self.path.join(GENERATIONS);
        if !exists(&generations)? {
            create_private_directory(&generations)?;
            sync_directory(&self.path)?;
        }
        ensure_private_directory(&generations)?;
        let pending = generations.join(format!(".pending-{operation}"));
        if exists(&pending)? {
            // 数据库从不选择临时目录，启动或重试可以回收未发布的写入
            ensure_private_directory(&pending)?;
            fs::remove_dir_all(&pending).context("清理未发布的托管轮换材料")?;
        }
        create_private_directory(&pending)?;
        create_private_directory(&pending.join("pki"))?;
        if let Replacement::PkiMigration(seed) = replacement {
            seed.write(&pending.join("pki"))?;
        }
        for (file, limit) in FINGERPRINT_FILES {
            let original = current.join(file);
            if matches!(replacement, Replacement::PkiMigration(_)) && file.starts_with("pki/") {
                continue;
            }
            if matches!(
                replacement,
                Replacement::Runtime(ManagedReplacement::TransportToken { .. })
            ) && file == "transport.token"
            {
                continue;
            }
            if let Replacement::Runtime(ManagedReplacement::GeneratedKeyring { generation }) =
                replacement
                && file == "notification-keys.json"
            {
                keyring::generate(&original, &pending.join(file), generation)?;
                continue;
            }
            let source = match replacement {
                Replacement::Runtime(ManagedReplacement::Trust { path, .. })
                    if file.starts_with("pki/") =>
                {
                    path.join(file.trim_start_matches("pki/"))
                }
                Replacement::Runtime(ManagedReplacement::Keyring { path, .. })
                    if file == "notification-keys.json" =>
                {
                    path.to_owned()
                }
                _ => original,
            };
            let data = read_regular(&source, limit)?;
            if let Replacement::Runtime(ManagedReplacement::Keyring { digest, .. }) = replacement
                && file == "notification-keys.json"
            {
                ensure!(
                    pki::fingerprint(&data) == digest,
                    "候选通知密钥环在校验后发生变化"
                );
            }
            pki::write_new(&pending.join(file), &data)?;
        }
        if let Replacement::Runtime(ManagedReplacement::TransportToken { retire }) = replacement {
            transport_token::stage(current, &pending, retire)?;
        } else if exists(&current.join(TRANSPORT_RING))? {
            let ring = read_regular(&current.join(TRANSPORT_RING), TRANSPORT_RING_LIMIT)?;
            pki::write_new(&pending.join(TRANSPORT_RING), &ring)?;
        }
        if let Replacement::Runtime(ManagedReplacement::Trust { generation, .. }) = replacement {
            let described = pki::describe_trust(&pending.join("pki"))?;
            ensure!(
                described.generation() == generation,
                "候选签发材料在校验后发生变化"
            );
        }
        let digest = read_materials(&pending)?.digest;
        sync_directory(&pending.join("pki"))?;
        sync_directory(&pending)?;
        publish_id(
            &generations,
            &generations.join(format!(".base-{operation}")),
            &format!(".base-{operation}.tmp"),
            base_digest,
        )?;
        let receipt = generations.join(format!(".operation-{operation}"));
        // 回执先持久化，任何崩溃点都能认出同一次操作已校验的文件
        publish_id(
            &generations,
            &receipt,
            &format!(".receipt-{operation}.tmp"),
            &digest,
        )?;
        self.resume_generation(operation, base_digest)?
            .context("托管材料发布回执缺失")
    }

    fn resume_generation(&self, operation: &str, base_digest: &str) -> Result<Option<String>> {
        validate_operation(operation)?;
        let generations = self.path.join(GENERATIONS);
        if !exists(&generations)? {
            return Ok(None);
        }
        ensure_private_directory(&generations)?;
        let receipt = generations.join(format!(".operation-{operation}"));
        if !exists(&receipt)? {
            return Ok(None);
        }
        let base = generations.join(format!(".base-{operation}"));
        if !exists(&base)? || load_installation(&base)? != base_digest {
            // 候选继承发布时的整套材料，基线变化后重新复制当前代次，避免覆盖其他已生效材料。
            fs::remove_file(&receipt)?;
            sync_directory(&generations)?;
            return Ok(None);
        }
        let digest = load_installation(&receipt)?;
        let target = generations.join(&digest);
        let pending = generations.join(format!(".pending-{operation}"));
        if exists(&target)? {
            ensure!(
                read_materials(&target)?.digest == digest,
                "已发布的托管轮换材料不完整"
            );
            if exists(&pending)? {
                ensure_private_directory(&pending)?;
                fs::remove_dir_all(&pending)?;
            }
        } else {
            ensure!(
                read_materials(&pending)?.digest == digest,
                "待发布的托管轮换材料与回执不一致"
            );
            fs::rename(&pending, &target).context("落盘托管轮换代次")?;
        }
        sync_directory(&generations)?;
        Ok(Some(digest))
    }
}

fn validate_operation(operation: &str) -> Result<()> {
    ensure!(
        operation.len() == 36
            && operation.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_hexdigit()
                }
            }),
        "托管轮换操作标识无效"
    );
    Ok(())
}
