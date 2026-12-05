//! 通过数据库读写管理入口的安全策略快照。

use super::SecurityPolicyDocument;
use anyhow::{Context, Result, ensure};
use tunnel_storage::Database;

pub(super) const NAMESPACE: &str = "login_security";
pub(super) const POLICY: &str = "policy";
const MAX_BYTES: usize = 8192;

/// 读取已保存的策略，空库采用默认安全设置。
pub(super) async fn load(database: &Database) -> Result<SecurityPolicyDocument> {
    let Some(contents) = database.runtime_value(NAMESPACE, POLICY).await? else {
        return Ok(SecurityPolicyDocument::default());
    };
    ensure!(contents.len() <= MAX_BYTES, "管理入口安全策略超过大小上限");
    serde_json::from_slice(&contents).context("解析管理入口安全策略")
}

/// 编码有界快照，用于独立提交或与封禁容量一起提交。
pub(super) fn encode(document: SecurityPolicyDocument) -> Result<Vec<u8>> {
    let contents = serde_json::to_vec(&document)?;
    ensure!(contents.len() <= MAX_BYTES, "管理入口安全策略超过大小上限");
    Ok(contents)
}
