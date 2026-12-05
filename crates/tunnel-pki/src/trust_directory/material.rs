//! 内存中的公开根证书、Tunnel CA 证书及签发私钥

use super::{
    IssuedIntermediate, Material, TrustStage, TrustStageResult, describe_material, pem_cert, read,
};
use crate::{Issuer, certificates, now, verify_server};
use anyhow::{Context, Result, ensure};
use std::path::Path;
use zeroize::Zeroizing;

/// 可持久化的在线签发材料。离线根私钥不属于此结构
#[derive(Clone)]
pub struct TrustMaterial {
    root: String,
    issuer: String,
    key: Zeroizing<String>,
}

impl TrustMaterial {
    /// 载入部署方提供的目录并核对签发路径、算法及私钥
    pub fn load(path: &Path) -> Result<Self> {
        let material = Self::from_material(read(path)?);
        material.issuer()?;
        Ok(material)
    }

    /// 从内存或持久化数据重建并验证签发材料
    pub fn new(root: String, issuer: String, key: Zeroizing<String>) -> Result<Self> {
        let material = Self { root, issuer, key };
        material.issuer()?;
        Ok(material)
    }

    /// 从使用离线根签发的新 Tunnel CA 构造在线材料
    pub fn from_issued(issued: IssuedIntermediate) -> Result<Self> {
        Self::new(issued.root, issued.certificate, issued.key)
    }

    /// 公开根信任包，按信任发布次序排列
    pub fn root_pem(&self) -> &str {
        &self.root
    }

    /// 公开的 Tunnel CA 证书
    pub fn issuer_pem(&self) -> &str {
        &self.issuer
    }

    /// 借用用于受保护持久化的 Tunnel CA 私钥
    pub fn key_pem(&self) -> &str {
        &self.key
    }

    /// 以当前可信链及其有效期构造签发器
    pub fn issuer(&self) -> Result<Issuer> {
        self.parsed()?.into_issuer()
    }

    /// 返回完全由证书计算的签发者和信任代次标识
    pub fn describe(&self) -> Result<TrustStageResult> {
        describe_material(self.parsed()?)
    }

    fn parsed(&self) -> Result<Material> {
        Material::from_pem(&self.root, self.issuer.clone(), self.key.clone())
    }

    fn from_material(material: Material) -> Self {
        Self {
            root: material.roots.iter().map(pem_cert).collect(),
            issuer: material.issuer_cert,
            key: material.issuer_key,
        }
    }
}

/// 校验阶段转换与网关叶证书后返回候选材料，供调用方原子发布
pub fn prepare_trust_material(
    current: &TrustMaterial,
    successor: Option<&TrustMaterial>,
    host: &str,
    phase: TrustStage,
) -> Result<TrustMaterial> {
    Ok(TrustMaterial::from_material(prepare_material(
        current.parsed()?,
        successor.map(TrustMaterial::parsed).transpose()?,
        host,
        phase,
    )?))
}

pub(super) fn prepare_material(
    mut material: Material,
    successor: Option<Material>,
    host: &str,
    phase: TrustStage,
) -> Result<Material> {
    let current_root = material.signing_root()?.clone();
    match phase {
        TrustStage::Trust | TrustStage::Activate => {
            let successor = successor.context("本阶段必须提供后继签发材料")?;
            ensure!(successor.roots.len() == 1, "后继签发目录必须只包含其签发根");
            let new_root = successor.signing_root()?.clone();
            if matches!(phase, TrustStage::Trust) {
                ensure!(
                    material.roots.len() == 1,
                    "当前已有重叠信任包，请先完成现有轮换"
                );
                if new_root != current_root {
                    material.roots.push(new_root);
                }
                successor.into_issuer()?.server(host)?;
            } else {
                ensure!(
                    material.roots.contains(&new_root),
                    "部署包含后继根的重叠信任包后才能启用签发"
                );
                ensure!(
                    certificates(&material.issuer_cert)? != certificates(&successor.issuer_cert)?,
                    "后继中间 CA 必须使用新证书"
                );
                material.issuer_cert = successor.issuer_cert;
                material.issuer_key = successor.issuer_key;
            }
        }
        TrustStage::Retire => {
            ensure!(successor.is_none(), "撤旧阶段只接受当前签发材料");
            ensure!(
                material.roots.len() == 2 && material.roots.last() == Some(&current_root),
                "只能从已启用后继签发的重叠信任包撤旧"
            );
            material.roots = vec![current_root];
        }
    }
    let root_pem = material.roots.iter().map(pem_cert).collect::<String>();
    let issuer = material.clone().into_issuer()?;
    ensure!(
        issuer.expires_at() >= now() + 3600,
        "签发材料剩余有效期不足一小时"
    );
    verify_server(&root_pem, host, &issuer.server(host)?)?;
    Ok(material)
}
