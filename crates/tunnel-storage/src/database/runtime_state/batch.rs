//! 批量读取运行状态，并在原生事务中处理更新、删除和逐块导入

use super::{MAX_ENTRIES, MAX_LIST_BYTES, validate_key, validate_namespace, validate_write};
use crate::{
    Database,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt;
use sqlx::QueryBuilder;
use std::collections::BTreeMap;

const READ_BATCH: usize = 128;
const DELETE_BATCH: usize = 512;

impl Database {
    /// 读取同一命名空间中最多 128 个指定的键，省略缺少的记录
    pub async fn runtime_values_for_keys(
        &self,
        namespace: &str,
        keys: &[String],
    ) -> Result<Vec<(String, Vec<u8>)>> {
        validate_namespace(namespace)?;
        ensure!(keys.len() <= READ_BATCH, "运行状态读取批次超过记录数上限");
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        for key in keys {
            validate_key(namespace, key)?;
        }
        let mut records = Vec::with_capacity(keys.len());
        let mut remaining = MAX_LIST_BYTES;
        native_read!(self, pool, {
            let mut query = QueryBuilder::new(
                "SELECT state_key,state_value FROM runtime_state WHERE namespace=",
            );
            query
                .push_bind(namespace.as_bytes())
                .push(" AND state_key IN (");
            let mut parameters = query.separated(",");
            for key in keys {
                parameters.push_bind(key.as_bytes());
            }
            parameters.push_unseparated(")");
            let mut rows = query.build_query_as::<(Vec<u8>, Vec<u8>)>().fetch(pool);
            while let Some((key, value)) = rows.try_next().await? {
                remaining = remaining
                    .checked_sub(key.len().saturating_add(value.len()))
                    .context("运行状态读取批次超过字节上限")?;
                records.push((String::from_utf8(key)?, value));
            }
        });
        Ok(records)
    }

    /// 在单个事务中插入或替换同一命名空间的一组状态
    pub async fn set_runtime_values(
        &self,
        namespace: &str,
        values: &[(&str, &[u8])],
    ) -> Result<()> {
        let changes: Vec<_> = values
            .iter()
            .map(|&(key, value)| (key, Some(value)))
            .collect();
        self.write_runtime_values(namespace, &changes).await
    }

    /// 在单个事务中按键顺序写入或删除状态，重复键使用最后一个值
    pub async fn write_runtime_values(
        &self,
        namespace: &str,
        changes: &[(&str, Option<&[u8]>)],
    ) -> Result<()> {
        validate_namespace(namespace)?;
        ensure!(changes.len() <= MAX_ENTRIES, "运行状态批次超过记录数上限");
        if changes.is_empty() {
            return Ok(());
        }
        for &(key, value) in changes {
            validate_write(namespace, key, value.unwrap_or_default())?;
        }
        let ordered: BTreeMap<_, _> = changes.iter().copied().collect();
        let mut tx = self.begin_native_write().await?;
        for (key, value) in ordered {
            self.apply_runtime_change(&mut tx, namespace, key, value)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// 逐条消费外部生成的键和值，整个迭代过程在同一事务提交
    /// 迭代器的读取、解码或校验失败会回滚已执行的变更
    pub async fn apply_runtime_values<I>(&self, namespace: &str, changes: I) -> Result<()>
    where
        I: IntoIterator<Item = Result<(String, Option<Vec<u8>>)>> + Send,
        I::IntoIter: Send,
    {
        validate_namespace(namespace)?;
        let mut tx = self.begin_native_write().await?;
        for change in changes {
            let (key, value) = change?;
            self.apply_runtime_change(&mut tx, namespace, &key, value.as_deref())
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// 原子删除一批键并保存最多一项状态，新增项优先于同键删除
    pub async fn update_runtime_entries(
        &self,
        namespace: &str,
        removed: &[String],
        entry: Option<(&str, &[u8])>,
    ) -> Result<()> {
        self.update_runtime_entries_in(namespace, removed, entry, None)
            .await
    }

    /// 同时更新一批运行条目及任意命名空间中的一个关联状态
    pub async fn update_runtime_entries_with_value(
        &self,
        namespace: &str,
        removed: &[String],
        entry: Option<(&str, &[u8])>,
        value: (&str, &str, &[u8]),
    ) -> Result<()> {
        self.update_runtime_entries_in(namespace, removed, entry, Some(value))
            .await
    }

    async fn update_runtime_entries_in(
        &self,
        namespace: &str,
        removed: &[String],
        entry: Option<(&str, &[u8])>,
        value: Option<(&str, &str, &[u8])>,
    ) -> Result<()> {
        validate_namespace(namespace)?;
        ensure!(
            removed.len() <= MAX_ENTRIES,
            "运行状态删除批次超过记录数上限"
        );
        for key in removed {
            validate_key(namespace, key)?;
        }
        if let Some((key, bytes)) = entry {
            validate_write(namespace, key, bytes)?;
        }
        if let Some((extra_namespace, key, bytes)) = value {
            validate_write(extra_namespace, key, bytes)?;
        }
        if removed.is_empty() && entry.is_none() && value.is_none() {
            return Ok(());
        }
        let mut tx = self.begin_native_write().await?;
        // SQLite 参数预算至少覆盖 512 个键和一个命名空间。
        for keys in removed.chunks(DELETE_BATCH) {
            native_transaction!(&mut tx, connection, {
                let mut query = QueryBuilder::new("DELETE FROM runtime_state WHERE namespace=");
                query
                    .push_bind(namespace.as_bytes())
                    .push(" AND state_key IN (");
                let mut parameters = query.separated(",");
                for key in keys {
                    parameters.push_bind(key.as_bytes());
                }
                parameters.push_unseparated(")");
                query.build().execute(connection).await?;
            });
        }
        if let Some((key, bytes)) = entry {
            self.upsert_runtime_value_in(&mut tx, namespace, key, bytes, false)
                .await?;
        }
        if let Some((extra_namespace, key, bytes)) = value {
            self.upsert_runtime_value_in(&mut tx, extra_namespace, key, bytes, false)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn apply_runtime_change(
        &self,
        tx: &mut NativeTransaction,
        namespace: &str,
        key: &str,
        value: Option<&[u8]>,
    ) -> Result<()> {
        match value {
            Some(bytes) => self.set_runtime_value_in(tx, namespace, key, bytes).await,
            None => {
                validate_key(namespace, key)?;
                self.replace_runtime_value_in(tx, namespace, key, None)
                    .await
            }
        }
    }
}
