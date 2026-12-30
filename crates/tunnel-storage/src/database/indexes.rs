//! 数据库索引声明、可重入创建和目录校验。

use super::connection::{MaintenanceSession, RuntimeConnection};
use crate::Backend;
use anyhow::{Context, Result, ensure};

pub(super) const PREFIX: &str = "CREATE INDEX ";
pub(super) const HISTORY: &str = "
CREATE INDEX configuration_events_time ON configuration_events(happened_at,operation_id);
CREATE INDEX configuration_events_owner_time ON configuration_events(owner,happened_at,operation_id);
CREATE INDEX configuration_events_resource ON configuration_events(owner,kind,resource,device,revision,phase);
CREATE INDEX configuration_events_pending ON configuration_events(kind,phase,happened_at,operation_id,owner);
CREATE INDEX configuration_events_operation_phase ON configuration_events(operation_id,owner,phase);
CREATE INDEX device_log_batches_cursor ON device_log_batches(device,end_cursor);
";
pub(super) const DEVICE_ROTATION: &str = "
CREATE INDEX device_rotation_active ON device_rotation_operations(device,status);
CREATE INDEX device_rotation_history ON device_rotation_operations(device,created_at,updated_at,id);
";
pub(super) const ACTIVITY: &str = crate::activity::INDEXES;
pub(super) const SECURITY: &str =
    "CREATE INDEX ingress_security_groups_order ON ingress_security_groups(global_order,id);";

const SQLITE: &str = "SELECT CASE WHEN c.\"desc\"=0 THEN COALESCE(c.name,'') ELSE '' END AS column_name \
    FROM pragma_index_list(?,'main') i JOIN pragma_index_xinfo(i.name,'main') c ON c.\"key\"=1 \
    WHERE i.name=? AND i.\"unique\"=0 AND i.partial=0 AND i.origin='c' ORDER BY c.seqno LIMIT 65";
const POSTGRES: &str = "SELECT CAST(a.attname AS text) AS column_name \
    FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class idx ON idx.oid=i.indexrelid \
    JOIN pg_catalog.pg_class t ON t.oid=i.indrelid JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace \
    JOIN pg_catalog.pg_am am ON am.oid=idx.relam \
    CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS c(attnum,position) \
    JOIN pg_catalog.pg_attribute a ON a.attrelid=t.oid AND a.attnum=c.attnum \
    WHERE n.nspname=current_schema() AND t.relname=$1 AND idx.relname=$2 AND am.amname='btree' \
    AND i.indisvalid AND i.indisready AND i.indislive AND NOT i.indisunique \
    AND i.indnatts=i.indnkeyatts AND i.indpred IS NULL AND i.indexprs IS NULL \
    AND 0=ALL(i.indoption::smallint[]) ORDER BY c.position LIMIT 65";
const MYSQL: &str = "SELECT CASE WHEN s.SUB_PART IS NULL AND s.COLLATION='A' \
    THEN COALESCE(s.COLUMN_NAME,'') ELSE '' END AS column_name \
    FROM information_schema.STATISTICS s \
    WHERE s.TABLE_SCHEMA=DATABASE() AND s.TABLE_NAME=? AND s.INDEX_NAME=? \
    AND s.INDEX_TYPE='BTREE' AND s.NON_UNIQUE=1 AND s.IS_VISIBLE='YES' ORDER BY s.SEQ_IN_INDEX LIMIT 65";

struct Definition<'a> {
    name: &'a str,
    table: &'a str,
    columns: &'a str,
}

impl<'a> Definition<'a> {
    fn parse(statement: &'a str) -> Result<Self> {
        let definition = statement.strip_prefix(PREFIX).context("索引定义格式无效")?;
        let (name, table_definition) = definition.split_once(" ON ").context("索引缺少目标表")?;
        let (table, columns) = table_definition
            .strip_suffix(')')
            .and_then(|definition| definition.split_once('('))
            .context("索引缺少索引列")?;
        Ok(Self {
            name,
            table,
            columns,
        })
    }
}

/// 核对声明的索引在目标表上可用，并按声明顺序索引指定列
pub(super) async fn validate(
    connection: &mut MaintenanceSession<'_>,
    backend: Backend,
    statement: &str,
) -> Result<()> {
    let definition = Definition::parse(statement)?;
    let catalog = match backend {
        Backend::Sqlite => SQLITE,
        Backend::Postgres => POSTGRES,
        Backend::Mysql => MYSQL,
    };
    let rows = connection
        .fetch_all(catalog, &[definition.table.into(), definition.name.into()])
        .await
        .with_context(|| format!("读取数据库索引 {} 的结构失败", definition.name))?;
    let actual = rows
        .iter()
        .map(|entry| entry.required_text(0))
        .collect::<Result<Vec<_>, _>>()?;
    ensure!(
        actual
            .iter()
            .map(String::as_str)
            .eq(definition.columns.split(',').map(str::trim)),
        "数据库索引 {} 缺失或实际结构与内置定义不符",
        definition.name
    );
    Ok(())
}

/// 以可重试方式创建内置索引，已存在时仍校验实际结构
pub(super) async fn install(
    connection: &mut MaintenanceSession<'_>,
    backend: Backend,
    statement: &str,
) -> Result<()> {
    let definition = Definition::parse(statement)?;
    if matches!(backend, Backend::Mysql) {
        // MySQL 的建索引操作会隐式提交，重入时查询目录，避免重复创建。
        let current = connection
            .fetch_one(
                "SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.statistics \
             WHERE table_schema=DATABASE() AND table_name=? AND index_name=?",
                &[definition.table.into(), definition.name.into()],
            )
            .await?
            .required_number(0)?;
        if current == 0 {
            connection.statement(statement).await?;
        }
    } else {
        let create = statement.replacen(PREFIX, "CREATE INDEX IF NOT EXISTS ", 1);
        connection.statement(&create).await?;
    }
    validate(connection, backend, statement).await
}
