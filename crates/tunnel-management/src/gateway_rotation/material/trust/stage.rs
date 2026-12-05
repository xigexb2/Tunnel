//! 每个轮换操作只接受一份已验证的候选材料，外部部署仅保存公开证明

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use tunnel_pki::{self as pki, TrustMaterial, TrustStageResult};
use tunnel_storage::Database;
use zeroize::Zeroizing;

const NAMESPACE: &str = "gateway_trust_stage";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Stage {
    pub summary: TrustStageResult,
    pub root: String,
    private: Option<Private>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Private {
    issuer: String,
    key: Zeroizing<String>,
}

impl Stage {
    pub(super) fn new(material: &TrustMaterial, managed: bool) -> Result<Self> {
        Ok(Self {
            summary: material.describe()?,
            root: material.root_pem().to_owned(),
            private: managed.then(|| Private {
                issuer: material.issuer_pem().to_owned(),
                key: Zeroizing::new(material.key_pem().to_owned()),
            }),
        })
    }

    pub(super) fn material(&self) -> Result<TrustMaterial> {
        let private = self
            .private
            .as_ref()
            .context("数据库暂存材料缺少托管私钥")?;
        let material = TrustMaterial::new(
            self.root.clone(),
            private.issuer.clone(),
            private.key.clone(),
        )?;
        ensure!(
            material.describe()?.generation() == self.summary.generation(),
            "暂存 CA 材料与登记代次不符"
        );
        Ok(material)
    }

    pub(super) async fn read(db: &Database, operation: &str) -> Result<Option<Self>> {
        let Some(value) = db.runtime_value(NAMESPACE, operation).await? else {
            return Ok(None);
        };
        let value = Zeroizing::new(value);
        let staged: Self = serde_json::from_slice(&value).context("读取已暂存的 CA 轮换材料")?;
        let roots = pki::certificates(&staged.root)?
            .iter()
            .map(|root| pki::fingerprint(root.as_ref()))
            .collect::<Vec<_>>();
        ensure!(
            roots == staged.summary.trusted_roots,
            "暂存根证书与登记代次不符"
        );
        Ok(Some(staged))
    }

    pub(super) async fn reserve(self, db: &Database, operation: &str) -> Result<Self> {
        let value = Zeroizing::new(serde_json::to_vec(&self)?);
        if db
            .compare_runtime_value(NAMESPACE, operation, None, Some(&value))
            .await?
        {
            return Ok(self);
        }
        Self::read(db, operation)
            .await?
            .context("暂存 CA 轮换材料已被清理")
    }

    pub(super) async fn discard(db: &Database, operation: &str) -> Result<()> {
        db.remove_runtime_value(NAMESPACE, operation).await
    }
}
