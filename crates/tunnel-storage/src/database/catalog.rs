//! 通过数据库目录校验业务表的实际结构。

use super::connection::MaintenanceSession;
use crate::Backend;
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;

const SQLITE: &str = "SELECT m.name AS table_name, c.name AS column_name, c.type AS column_type, \
    m.type AS table_kind, '' AS table_collation, CAST(c.pk AS BIGINT) AS primary_position, \
    CAST(c.\"notnull\" AS BIGINT) AS required FROM sqlite_master m, pragma_table_xinfo(m.name) c \
    WHERE m.type IN ('table','view') AND m.name NOT GLOB 'sqlite_*' ORDER BY m.name,c.cid LIMIT 8193";
const POSTGRES: &str = "SELECT CAST(r.relname AS text) AS table_name, COALESCE(CAST(a.attname AS text),'') AS column_name, \
    COALESCE(format_type(a.atttypid,a.atttypmod),'') AS column_type, CAST(r.relkind AS text) AS table_kind, '' AS table_collation, \
    CAST(COALESCE(array_position(p.conkey,a.attnum),0) AS bigint) AS primary_position, \
    CASE WHEN a.attnotnull THEN 1::bigint ELSE 0::bigint END AS required \
    FROM pg_catalog.pg_class r JOIN pg_catalog.pg_namespace n ON n.oid=r.relnamespace \
    LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid=r.oid AND a.attnum>0 AND NOT a.attisdropped \
    LEFT JOIN pg_catalog.pg_constraint p ON p.conrelid=r.oid AND p.contype='p' \
    WHERE n.nspname=current_schema() AND r.relkind IN ('r','p','v','m','f') \
    ORDER BY r.relname,a.attnum LIMIT 8193";
const MYSQL: &str = "SELECT c.TABLE_NAME AS table_name,c.COLUMN_NAME AS column_name,c.COLUMN_TYPE AS column_type, \
    COALESCE(t.ENGINE,t.TABLE_TYPE) AS table_kind,COALESCE(t.TABLE_COLLATION,'') AS table_collation, \
    CAST(COALESCE(p.ORDINAL_POSITION,0) AS SIGNED) AS primary_position, \
    CAST(c.IS_NULLABLE='NO' AS SIGNED) AS required \
    FROM information_schema.COLUMNS c JOIN information_schema.TABLES t \
    ON t.TABLE_SCHEMA=c.TABLE_SCHEMA AND t.TABLE_NAME=c.TABLE_NAME \
    LEFT JOIN information_schema.KEY_COLUMN_USAGE p ON p.TABLE_SCHEMA=c.TABLE_SCHEMA AND p.TABLE_NAME=c.TABLE_NAME \
    AND p.COLUMN_NAME=c.COLUMN_NAME AND p.CONSTRAINT_NAME='PRIMARY' WHERE c.TABLE_SCHEMA=DATABASE() \
    ORDER BY c.TABLE_NAME,c.ORDINAL_POSITION LIMIT 8193";

/// 由数据库目录查询重建的表和列定义，用于核对当前安装结构
#[derive(Default)]
pub(super) struct Catalog(BTreeMap<String, Table>);

struct Table {
    columns: Vec<Column>,
    valid_kind: bool,
}

struct Column {
    name: String,
    data_type: String,
    primary_position: i64,
    required: bool,
}

impl Catalog {
    pub(super) async fn read(
        connection: &mut MaintenanceSession<'_>,
        backend: Backend,
    ) -> Result<Self> {
        let statement = match backend {
            Backend::Sqlite => SQLITE,
            Backend::Postgres => POSTGRES,
            Backend::Mysql => MYSQL,
        };
        let rows = connection
            .fetch_all(statement, &[])
            .await
            .context("读取数据库结构目录失败")?;
        ensure!(rows.len() < 8193, "数据库结构目录超出支持范围");
        let mut catalog = Self::default();
        for entry in &rows {
            let table_name = entry.required_text(0)?;
            let kind = entry.required_text(3)?;
            let valid_kind = match backend {
                Backend::Sqlite => kind == "table",
                Backend::Postgres => kind == "r",
                Backend::Mysql => {
                    let collation = entry.required_text(4)?;
                    // MySQL 的现有安装可能使用 utf8mb4_bin、utf8mb4_0900_ai_ci 等排序规则。
                    // 排序规则不改变列结构校验，外键兼容性由迁移 DDL 单独处理。
                    kind.eq_ignore_ascii_case("innodb") && collation.starts_with("utf8mb4_")
                }
            };
            catalog
                .0
                .entry(table_name)
                .or_insert_with(|| Table {
                    columns: Vec::new(),
                    valid_kind,
                })
                .columns
                .push(Column {
                    name: entry.required_text(1)?,
                    data_type: normalized_type(&entry.required_text(2)?),
                    primary_position: entry.required_number(5)?,
                    required: entry.required_number(6)? != 0,
                });
        }
        Ok(catalog)
    }

    pub(super) fn contains(&self, table: &str) -> bool {
        self.0.contains_key(table)
    }

    pub(super) fn tables(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// 比对列顺序、类型、主键次序和非空声明，按就绪状态决定表是否必须存在
    pub(super) fn validate(&self, ddl: &str, required: bool) -> Result<()> {
        let (name, fields) = table_definition(ddl)?;
        let Some(table) = self.0.get(name) else {
            ensure!(!required, "缺少内置数据库表 {name}");
            return Ok(());
        };
        ensure!(table.valid_kind, "数据库表 {name} 的类型或存储选项不匹配");
        let mut expected = Vec::new();
        let mut primary = Vec::new();
        let mut depth = 0_u32;
        let mut start = 0;
        // 内置语句只使用标准列类型与括号表达式，分隔符必须位于列定义顶层。
        for (index, character) in fields.char_indices().chain([(fields.len(), ',')]) {
            match character {
                '(' => depth += 1,
                ')' => depth = depth.checked_sub(1).context("内置建表语句括号不匹配")?,
                ',' if depth == 0 => {
                    let definition = fields[start..index].trim();
                    let mut tokens = definition.split_whitespace();
                    let column = tokens.next().context("内置建表语句缺少列定义")?;
                    let first = column.split('(').next().context("内置建表语句格式无效")?;
                    if first == "PRIMARY" {
                        let key = definition.trim_start_matches("PRIMARY KEY").trim();
                        let names = key
                            .strip_prefix('(')
                            .and_then(|key| key.strip_suffix(')'))
                            .context("内置表主键定义格式无效")?;
                        primary.extend(names.split(',').map(str::trim));
                    } else if !matches!(first, "UNIQUE" | "FOREIGN" | "CHECK" | "CONSTRAINT") {
                        let data_type = tokens.next().context("内置建表语句未声明列类型")?;
                        if definition.contains(" PRIMARY KEY") {
                            primary.push(column);
                        }
                        expected.push((
                            column,
                            normalized_type(data_type),
                            definition.contains(" NOT NULL"),
                        ));
                    }
                    start = index + 1;
                }
                _ => {}
            }
        }
        ensure!(depth == 0, "内置建表语句括号未闭合");
        ensure!(
            table.columns.len() == expected.len(),
            "数据库表 {name} 的列数与内置版本不匹配"
        );
        for (column, data_type, required) in expected {
            // 历史迁移只能安全地追加列，数据库列顺序可能与当前建表语句不同。
            // 按列名核对定义，避免把合法的追加列误判为结构损坏。
            let actual = table
                .columns
                .iter()
                .find(|actual| actual.name == column)
                .with_context(|| format!("数据库表 {name} 缺少列 {column}"))?;
            let primary_position = primary
                .iter()
                .position(|name| *name == column)
                .map_or(0, |index| index as i64 + 1);
            // PostgreSQL 和 MySQL 会为主键隐式设置非空，SQLite 的普通主键列允许保留声明值。
            let required_matches =
                actual.required == required || (primary_position > 0 && !required);
            ensure!(
                actual.name == column
                    && actual.data_type == data_type
                    && actual.primary_position == primary_position
                    && required_matches,
                "数据库表 {name} 的列 {column} 与内置版本不匹配"
            );
        }
        Ok(())
    }
}

/// 从内置建表语句提取受限表名与字段段落，仅消费仓库自己的 DDL
pub(super) fn table_definition(ddl: &str) -> Result<(&str, &str)> {
    let (prefix, fields) = ddl.split_once('(').context("内置建表语句缺少字段")?;
    let table = prefix
        .trim()
        .strip_prefix("CREATE TABLE IF NOT EXISTS ")
        .context("内置建表语句格式无效")?;
    ensure!(
        !table.is_empty()
            && table
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
        "内置数据库表名无效"
    );
    let fields = fields
        .trim_end()
        .strip_suffix(')')
        .context("内置建表语句缺少右括号")?;
    Ok((table, fields))
}

fn normalized_type(data_type: &str) -> String {
    let data_type = data_type.trim().to_ascii_lowercase();
    if let Some(length) = data_type.strip_prefix("character varying") {
        return format!("varchar{length}");
    }
    // MariaDB 的整数显示宽度不改变 64 位有符号存储类型。
    if data_type == "bigint(20)" {
        return "bigint".to_owned();
    }
    data_type
}
