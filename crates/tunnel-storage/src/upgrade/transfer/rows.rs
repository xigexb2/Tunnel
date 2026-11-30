//! 有界批量复制内置业务表，逐表核对类型、行数和内容

use super::super::{
    catalog::{Catalog, table_definition},
    ledger,
};
use crate::{Backend, row};
use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt;
use ring::digest::{Context as Hash, SHA256};
use sqlx::{Any, AnyConnection, Row, Transaction, ValueRef, any::AnyRow};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

const MAX_BATCH_ROWS: usize = 64;
const MAX_BATCH_BYTES: usize = 1024 * 1024;
const RUNTIME_TABLES: &[&str] = &["gateway_runtime_lease", "database_cutover"];

pub(super) struct Table<'a> {
    name: &'a str,
    columns: Vec<(String, Kind)>,
}

enum Kind {
    Number,
    Text,
}

enum Value {
    Number(Option<i64>),
    Text(Option<String>),
}

#[derive(Default, PartialEq)]
struct Summary {
    rows: u64,
    checksum: [u64; 4],
}

impl Table<'_> {
    pub(super) fn name(&self) -> &str {
        self.name
    }
}

pub(super) async fn plan(
    connection: &mut AnyConnection,
    backend: Backend,
) -> Result<Vec<Table<'static>>> {
    let actual = Catalog::read(connection, backend).await?;
    let definitions = ledger::installed_statements()
        .map(|ddl| table_definition(ddl).map(|(table, fields)| (table, dependencies(fields))))
        .collect::<Result<BTreeMap<_, _>>>()?;
    ensure!(
        actual
            .tables()
            .all(|table| ledger::is_internal_table(table) || definitions.contains_key(table)),
        "源库含有当前版本无法迁移的额外表"
    );
    let mut pending: BTreeMap<_, _> = definitions
        .into_iter()
        .filter(|(name, _)| !RUNTIME_TABLES.contains(name))
        .collect();
    let mut completed = BTreeSet::new();
    let mut tables = Vec::with_capacity(pending.len());
    while !pending.is_empty() {
        let (table, _) = pending
            .iter()
            .find(|(_, dependencies)| {
                dependencies
                    .iter()
                    .all(|dependency| completed.contains(dependency))
            })
            .context("待迁移表的外键存在循环或未定义父表")?;
        let table = *table;
        let columns = actual
            .columns(table)?
            .map(|(name, data_type)| {
                let kind = if data_type == "bigint" {
                    Kind::Number
                } else if data_type == "text" || data_type.starts_with("varchar(") {
                    Kind::Text
                } else {
                    anyhow::bail!("表 [{table}] 列 [{name}] 的类型 [{data_type}] 无法跨库迁移");
                };
                Ok((name.to_owned(), kind))
            })
            .collect::<Result<Vec<_>>>()?;
        tables.push(Table {
            name: table,
            columns,
        });
        pending.remove(table);
        completed.insert(table);
    }
    Ok(tables)
}

fn dependencies(fields: &str) -> BTreeSet<&str> {
    fields
        .split("REFERENCES ")
        .skip(1)
        .filter_map(|part| part.trim_start().split(['(', ' ', '\n']).next())
        .collect()
}

pub(super) async fn require_empty(
    connection: &mut AnyConnection,
    backend: Backend,
    tables: &[Table<'_>],
) -> Result<()> {
    let actual = Catalog::read(connection, backend).await?;
    for name in actual
        .tables()
        .filter(|table| !ledger::is_internal_table(table))
    {
        ensure!(
            RUNTIME_TABLES.contains(&name) || tables.iter().any(|table| table.name == name),
            "目标库含有当前版本无法迁移的额外表 [{name}]"
        );
        if !RUNTIME_TABLES.contains(&name) {
            require_table_empty(connection, backend, name).await?;
        }
    }
    Ok(())
}

pub(super) async fn require_table_empty(
    connection: &mut AnyConnection,
    backend: Backend,
    name: &str,
) -> Result<()> {
    let integer = if matches!(backend, Backend::Mysql) {
        "SIGNED"
    } else {
        "BIGINT"
    };
    let statement = format!(
        "SELECT CAST(1 AS {integer}) FROM {} LIMIT 1",
        identifier(backend, name)
    );
    let any = sqlx::query_scalar::<_, i64>(&statement)
        .fetch_optional(connection)
        .await?;
    ensure!(any.is_none(), "目标库业务表 [{name}] 已有数据");
    Ok(())
}

pub(super) async fn copy(
    table: &Table<'_>,
    source_backend: Backend,
    source: &mut Transaction<'_, Any>,
    target_backend: Backend,
    target: &mut Transaction<'_, Any>,
) -> Result<u64> {
    let mut expected = Summary::default();
    let mut records = Vec::with_capacity(MAX_BATCH_ROWS);
    let mut bytes = 0;
    {
        let select = select(source_backend, table);
        let mut stream = sqlx::query(&select).fetch(&mut **source);
        while let Some(record) = stream.try_next().await? {
            let values = record_values(table, &record)?;
            expected.append(&values)?;
            bytes += values.iter().map(Value::size).sum::<usize>();
            records.push(values);
            if records.len() >= MAX_BATCH_ROWS || bytes >= MAX_BATCH_BYTES {
                insert(target_backend, table, target, &records).await?;
                records.clear();
                bytes = 0;
            }
        }
    }
    if !records.is_empty() {
        insert(target_backend, table, target, &records).await?;
    }
    let mut actual = Summary::default();
    let select = select(target_backend, table);
    let mut stream = sqlx::query(&select).fetch(&mut **target);
    while let Some(record) = stream.try_next().await? {
        let values = record_values(table, &record)?;
        actual.append(&values)?;
    }
    ensure!(actual == expected, "目标数据的行数或内容校验不匹配");
    Ok(expected.rows)
}

async fn insert(
    backend: Backend,
    table: &Table<'_>,
    target: &mut Transaction<'_, Any>,
    records: &[Vec<Value>],
) -> Result<()> {
    let mut next = 1;
    let fields = fields(backend, table);
    let name = identifier(backend, table.name);
    let mut statement = format!("INSERT INTO {name}({fields}) VALUES");
    for index in 0..records.len() {
        if index != 0 {
            statement.push(',');
        }
        statement.push('(');
        for index in 0..table.columns.len() {
            if index != 0 {
                statement.push(',');
            }
            if matches!(backend, Backend::Postgres) {
                write!(statement, "${next}")?;
                next += 1;
            } else {
                statement.push('?');
            }
        }
        statement.push(')');
    }
    let mut query = sqlx::query(&statement);
    for record in records {
        for value in record {
            query = match value {
                Value::Number(value) => query.bind(*value),
                Value::Text(value) => query.bind(value.as_deref()),
            };
        }
    }
    let result = query.execute(&mut **target).await?;
    ensure!(
        result.rows_affected() == records.len() as u64,
        "目标写入行数不匹配"
    );
    Ok(())
}

fn record_values(table: &Table<'_>, record: &AnyRow) -> Result<Vec<Value>> {
    table
        .columns
        .iter()
        .enumerate()
        .map(|(index, (_, kind))| match kind {
            Kind::Number => Ok(Value::Number(record.try_get(index)?)),
            Kind::Text if record.try_get_raw(index)?.is_null() => Ok(Value::Text(None)),
            Kind::Text => Ok(Value::Text(Some(row::utf8(record, index)?))),
        })
        .collect()
}

fn select(backend: Backend, table: &Table<'_>) -> String {
    format!(
        "SELECT {} FROM {}",
        fields(backend, table),
        identifier(backend, table.name)
    )
}

fn fields(backend: Backend, table: &Table<'_>) -> String {
    table
        .columns
        .iter()
        .map(|(name, _)| identifier(backend, name))
        .collect::<Vec<_>>()
        .join(",")
}

fn identifier(backend: Backend, name: &str) -> String {
    // 所有标识来自已经校验的内置表和字段定义
    let quote = if matches!(backend, Backend::Mysql) {
        '\u{60}'
    } else {
        '"'
    };
    format!("{quote}{name}{quote}")
}

impl Value {
    fn size(&self) -> usize {
        match self {
            Self::Text(Some(value)) => value.len(),
            _ => 8,
        }
    }
}

impl Summary {
    fn append(&mut self, row: &[Value]) -> Result<()> {
        let mut hash = Hash::new(&SHA256);
        for field in row {
            match field {
                Value::Number(None) | Value::Text(None) => hash.update(&[0]),
                Value::Number(Some(value)) => {
                    hash.update(&[1]);
                    hash.update(&value.to_le_bytes());
                }
                Value::Text(Some(value)) => {
                    hash.update(&[2]);
                    hash.update(&(value.len() as u64).to_le_bytes());
                    hash.update(value.as_bytes());
                }
            }
        }
        // 不同数据库的字符排序规则可以不同，摘要按行独立计算后累加
        let digest = hash.finish();
        for (sum, bytes) in self
            .checksum
            .iter_mut()
            .zip(digest.as_ref().as_chunks::<8>().0)
        {
            *sum = sum.wrapping_add(u64::from_le_bytes(*bytes));
        }
        self.rows = self.rows.checked_add(1).context("迁移行数超出范围")?;
        Ok(())
    }
}
