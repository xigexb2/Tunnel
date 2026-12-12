//! 在设备锁内比较证书指纹，并原子提交新指纹、历史登记和加密私钥。
//!
//! author: xigexb
//! data: 2026-12-12T13:33:28+08:00
//! since: 0.0.2

use crate::{ClientType, Database, repository::NativeTransaction};
use anyhow::{Result, ensure};
use uuid::Uuid;

const HEAD: &str = "frp_client_head";
const MATERIAL: &str = "frp_client_material";
const HISTORY: &str = "frp_certificate_history";

impl Database {
    /// 已吊销记录保留空指纹，避免自动部署流程重新签发。
    pub async fn frp_certificate_head(&self, id: Uuid) -> Result<Option<String>> {
        self.runtime_value(HEAD, &id.to_string())
            .await?
            .map(String::from_utf8)
            .transpose()
            .map_err(Into::into)
    }

    /// 在同一事务快照内取得匹配的指纹和密文，避免轮换时拼接两代材料。
    pub async fn frp_certificate_package(&self, id: Uuid) -> Result<Option<(String, Vec<u8>)>> {
        let key = id.to_string();
        let mut tx = self.begin_native_write().await?;
        let Some(head) = self
            .runtime_value_in(&mut tx, HEAD, &key)
            .await?
            .filter(|v| !v.is_empty())
        else {
            return Ok(None);
        };
        let material = self
            .runtime_value_in(&mut tx, MATERIAL, &key)
            .await?
            .ok_or_else(|| anyhow::anyhow!("FRP 客户端证书材料缺失"))?;
        tx.commit().await?;
        Ok(Some((String::from_utf8(head)?, material)))
    }

    /// 比较旧指纹后安装或吊销。历史指纹永久占用，拒绝跨实例及重新导入已吊销的证书。
    pub async fn set_frp_client_certificate(
        &self,
        id: Uuid,
        expected: Option<&str>,
        next: Option<(&str, &[u8])>,
    ) -> Result<bool> {
        let key = id.to_string();
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, &key).await?;
        if self.client_type_in(&mut tx, &key).await? != ClientType::Frp {
            return Ok(false);
        }
        let previous = self.runtime_value_in(&mut tx, HEAD, &key).await?;
        if previous.as_deref() != expected.map(str::as_bytes) {
            return Ok(false);
        }
        if let Some((fingerprint, sealed)) = next {
            ensure!(
                fingerprint.len() == 64
                    && fingerprint
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "FRP 证书指纹无效"
            );
            // 为本次写入生成唯一占位，利用主键处理多进程并发导入同一证书。
            let reservation = Uuid::new_v4();
            self.upsert_runtime_value_in(
                &mut tx,
                HISTORY,
                fingerprint,
                reservation.as_bytes(),
                true,
            )
            .await?;
            let owner = self.runtime_value_in(&mut tx, HISTORY, fingerprint).await?;
            if owner.as_deref() != Some(reservation.as_bytes().as_slice()) {
                return Ok(false);
            }
            self.set_runtime_value_in(&mut tx, MATERIAL, &key, sealed)
                .await?;
            self.set_runtime_value_in(&mut tx, HEAD, &key, fingerprint.as_bytes())
                .await?;
        } else {
            self.replace_runtime_value_in(&mut tx, MATERIAL, &key, None)
                .await?;
            self.set_runtime_value_in(&mut tx, HEAD, &key, b"").await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// 随设备记录删除可用证书及密文，保留禁止重复绑定的历史指纹。
    pub(crate) async fn delete_frp_certificate_in(
        &self,
        tx: &mut NativeTransaction,
        id: &str,
    ) -> Result<()> {
        self.replace_runtime_value_in(tx, HEAD, id, None).await?;
        self.replace_runtime_value_in(tx, MATERIAL, id, None).await
    }
}
