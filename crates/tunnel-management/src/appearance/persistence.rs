//! 在数据库中一次提交外观设置与图片快照。

use super::{Document, MAX_BODY_BYTES};
use anyhow::{Context, Result, ensure};
use tunnel_storage::Database;

const NAMESPACE: &str = "console_appearance";
const SETTINGS: &str = "settings";

/// 读取有界快照，空库使用默认外观。
pub(super) async fn load(database: &Database) -> Result<Document> {
    let Some(contents) = database.runtime_value(NAMESPACE, SETTINGS).await? else {
        return Ok(Document::default());
    };
    ensure!(
        contents.len() <= MAX_BODY_BYTES,
        "管理台外观设置超过大小上限"
    );
    serde_json::from_slice(&contents).context("解析管理台外观设置")
}

/// 在有界长度内提交已经校验的外观快照。
pub(super) async fn save(database: &Database, contents: &[u8]) -> Result<()> {
    ensure!(
        contents.len() <= MAX_BODY_BYTES,
        "管理台外观设置超过大小上限"
    );
    database
        .set_runtime_value(NAMESPACE, SETTINGS, contents)
        .await
        .context("提交管理台外观设置")
}
