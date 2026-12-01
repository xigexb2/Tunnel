//! 解除停用映射的端口占用，启用映射通过独立登记表保证唯一。

use super::catalog::Catalog;
use super::connection::{MigrationSession, RuntimeConnection};
use crate::{Backend, mappings};
use anyhow::{Context, Result, ensure};

pub(super) const SQL_VERSION: i64 = 18;
pub(super) const DDL: &str = "CREATE TABLE IF NOT EXISTS native_routes (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, label VARCHAR(120) NOT NULL,
    kind VARCHAR(8) NOT NULL, provider VARCHAR(36) NOT NULL, target VARCHAR(80) NOT NULL,
    enabled BIGINT NOT NULL, port BIGINT NOT NULL CHECK(port BETWEEN 1 AND 65535),
    udp_responses BIGINT NOT NULL DEFAULT -1 CHECK(udp_responses BETWEEN -1 AND 1024),
    udp_timeout_ms BIGINT NOT NULL DEFAULT -1 CHECK(udp_timeout_ms BETWEEN -1 AND 60000),
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner) REFERENCES accounts(username), FOREIGN KEY(provider) REFERENCES devices(id)
)";
const FIELDS: &str =
    "owner,path,label,kind,provider,target,enabled,port,udp_responses,udp_timeout_ms";
const CLAIMS: &str = "native_port_claims";
const ROUTES: &str = "native_routes";

const SQLITE_INDEX: &str = "SELECT idx.name AS name,'' AS constraint_name
    FROM pragma_index_list('native_routes') idx
    JOIN pragma_index_info(idx.name) cols
    WHERE idx.\"unique\"=1 AND idx.partial=0
    GROUP BY idx.name
    HAVING COUNT(*)=2 AND SUM(CASE WHEN cols.name IN ('kind','port') THEN 1 ELSE 0 END)=2";

const MYSQL_INDEX: &str = "SELECT index_name AS name,'' AS constraint_name
    FROM information_schema.statistics
    WHERE table_schema=DATABASE() AND table_name='native_routes' AND non_unique=0
    GROUP BY index_name
    HAVING COUNT(*)=2 AND SUM(CASE WHEN column_name IN ('kind','port') AND sub_part IS NULL
    THEN 1 ELSE 0 END)=2";

const POSTGRES_INDEX: &str = "SELECT CAST(idx.relname AS TEXT) AS name,
    CAST(COALESCE(con.conname,'') AS TEXT) AS constraint_name
    FROM pg_catalog.pg_index i
    JOIN pg_catalog.pg_class t ON t.oid=i.indrelid
    JOIN pg_catalog.pg_class idx ON idx.oid=i.indexrelid
    JOIN pg_catalog.pg_namespace ns ON ns.oid=t.relnamespace
    JOIN pg_catalog.pg_attribute a ON a.attrelid=t.oid AND a.attnum=i.indkey[0]
    JOIN pg_catalog.pg_attribute b ON b.attrelid=t.oid AND b.attnum=i.indkey[1]
    LEFT JOIN pg_catalog.pg_constraint con ON con.conindid=i.indexrelid AND con.contype='u'
    WHERE ns.nspname=current_schema() AND t.relname='native_routes'
    AND i.indisunique AND NOT i.indisprimary AND i.indpred IS NULL AND i.indexprs IS NULL
    AND i.indnkeyatts=2
    AND ((a.attname='kind' AND b.attname='port') OR (a.attname='port' AND b.attname='kind'))";

async fn former_unique(
    connection: &mut MigrationSession<'_>,
    backend: Backend,
) -> Result<Option<(String, String)>> {
    let query = match backend {
        Backend::Sqlite => SQLITE_INDEX,
        Backend::Postgres => POSTGRES_INDEX,
        Backend::Mysql => MYSQL_INDEX,
    };
    let rows = connection.fetch_all(query, &[]).await?;
    ensure!(rows.len() <= 1, "原生映射存在多个历史端口唯一约束");
    rows.first()
        .map(|entry| Ok((entry.required_text(0)?, entry.required_text(1)?)))
        .transpose()
}

pub(super) async fn inspect(
    connection: &mut MigrationSession<'_>,
    backend: Backend,
    catalog: &Catalog,
    applied: usize,
    pending: bool,
) -> Result<()> {
    if !catalog.contains(ROUTES) {
        return Ok(());
    }
    let former = former_unique(connection, backend).await?;
    let version = SQL_VERSION as usize;
    if applied >= version {
        ensure!(former.is_none(), "原生映射仍存在停用端口唯一约束");
        return validate_claims(connection).await;
    }
    // MySQL 的索引和建表操作可能先于迁移台账提交。
    let mysql_replay = applied + 1 == version && pending && matches!(backend, Backend::Mysql);
    if !mysql_replay {
        ensure!(!catalog.contains(CLAIMS), "原生端口登记表早于迁移版本出现");
        ensure!(former.is_some(), "原生映射缺少历史端口唯一约束");
    }
    Ok(())
}

pub(super) async fn apply(
    connection: &mut MigrationSession<'_>,
    backend: Backend,
    catalog: &Catalog,
) -> Result<()> {
    catalog.validate(DDL, true)?;
    let invalid = connection
        .fetch_optional(
            "SELECT owner FROM native_routes WHERE enabled NOT IN (0,1) LIMIT 1",
            &[],
        )
        .await?;
    ensure!(invalid.is_none(), "原生映射存在无效启用状态");
    if let Some((index, constraint)) = former_unique(connection, backend).await? {
        match backend {
            Backend::Sqlite => rebuild_sqlite(connection).await?,
            Backend::Postgres => {
                let statement = if constraint.is_empty() {
                    format!("DROP INDEX \"{}\"", index.replace('"', "\"\""))
                } else {
                    format!(
                        "ALTER TABLE native_routes DROP CONSTRAINT \"{}\"",
                        constraint.replace('"', "\"\""),
                    )
                };
                connection.statement(&statement).await?;
            }
            Backend::Mysql => {
                let quote = char::from(96);
                let quoted = index.replace(quote, &format!("{quote}{quote}"));
                let statement =
                    format!("ALTER TABLE native_routes DROP INDEX {quote}{quoted}{quote}");
                connection.statement(&statement).await?;
            }
        }
    }
    if !catalog.contains(CLAIMS) {
        let schema = mappings::native_ports::SCHEMA.trim().trim_end_matches(';');
        let statement = super::ledger::dialect_ddl(backend, schema);
        connection.statement(&statement).await?;
    }
    connection.statement(
        "INSERT INTO native_port_claims(kind,port,owner,path)
         SELECT n.kind,n.port,n.owner,n.path FROM native_routes n WHERE n.enabled=1
         AND NOT EXISTS(SELECT 1 FROM native_port_claims c WHERE c.owner=n.owner AND c.path=n.path)",
    )
    .await?;
    validate_claims(connection).await
}

async fn validate_claims(connection: &mut MigrationSession<'_>) -> Result<()> {
    let stray = connection
        .fetch_optional(
            "SELECT c.port FROM native_port_claims c LEFT JOIN native_routes n
         ON n.owner=c.owner AND n.path=c.path
         WHERE n.path IS NULL OR n.enabled<>1 OR n.kind<>c.kind OR n.port<>c.port LIMIT 1",
            &[],
        )
        .await?;
    let missing = connection
        .fetch_optional(
            "SELECT n.path FROM native_routes n LEFT JOIN native_port_claims c
         ON c.owner=n.owner AND c.path=n.path WHERE n.enabled=1 AND c.path IS NULL LIMIT 1",
            &[],
        )
        .await?;
    ensure!(
        stray.is_none() && missing.is_none(),
        "原生映射和端口登记状态不匹配"
    );
    Ok(())
}

pub(super) async fn sqlite_foreign_keys(
    connection: &mut MigrationSession<'_>,
    enabled: bool,
) -> Result<()> {
    let statement = if enabled {
        "PRAGMA foreign_keys=ON"
    } else {
        "PRAGMA foreign_keys=OFF"
    };
    connection.statement(statement).await?;
    let actual = connection
        .fetch_one("PRAGMA foreign_keys", &[])
        .await?
        .required_number(0)?;
    ensure!(
        actual == i64::from(enabled),
        "无法设置 SQLite 迁移连接外键开关"
    );
    Ok(())
}

async fn rebuild_sqlite(connection: &mut MigrationSession<'_>) -> Result<()> {
    let unexpected = connection
        .fetch_optional(
            "SELECT name FROM sqlite_schema WHERE tbl_name='native_routes'
         AND type IN ('index','trigger') AND sql IS NOT NULL LIMIT 1",
            &[],
        )
        .await?;
    ensure!(
        unexpected.is_none(),
        "原生映射存在外部索引或触发器，无法安全升级"
    );
    let create = DDL.replacen("IF NOT EXISTS native_routes", "native_routes_v18", 1);
    connection.statement(&create).await?;
    let copy =
        format!("INSERT INTO native_routes_v18({FIELDS}) SELECT {FIELDS} FROM native_routes");
    let copied = connection.execute(&copy, &[]).await?;
    let expected = connection
        .fetch_one("SELECT COUNT(*) FROM native_routes", &[])
        .await?
        .required_number(0)?;
    ensure!(
        u64::try_from(expected)? == copied,
        "复制 SQLite 原生映射记录不完整"
    );
    connection.statement("DROP TABLE native_routes").await?;
    connection
        .statement("ALTER TABLE native_routes_v18 RENAME TO native_routes")
        .await?;
    let invalid = connection
        .fetch_optional("PRAGMA foreign_key_check", &[])
        .await
        .context("核对 SQLite 外键失败")?;
    ensure!(invalid.is_none(), "SQLite 原生端口升级后的外键校验失败");
    Ok(())
}
