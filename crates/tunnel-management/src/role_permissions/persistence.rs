//! 通过数据库读写用户角色授权快照。

use super::Policy;
use anyhow::{Context, Result, ensure};
use tunnel_storage::Database;

const NAMESPACE: &str = "console_role_permissions";
const USER: &str = "user";
const MAX_BYTES: usize = 32 * 1024;

/// 读取已保存的授权，缺失时采用默认策略。
pub(super) async fn load(database: &Database) -> Result<Policy> {
    let Some(contents) = database.runtime_value(NAMESPACE, USER).await? else {
        return Ok(Policy::default());
    };
    ensure!(contents.len() <= MAX_BYTES, "角色授权超过大小上限");
    serde_json::from_slice(&contents).context("解析角色授权")
}

/// 一次提交角色启停状态、授权项与版本。
pub(super) async fn save(database: &Database, policy: &Policy) -> Result<()> {
    let contents = serde_json::to_vec(policy)?;
    ensure!(contents.len() <= MAX_BYTES, "角色授权超过大小上限");
    database
        .set_runtime_value(NAMESPACE, USER, &contents)
        .await
        .context("提交角色授权")
}
