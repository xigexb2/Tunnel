//! 端口组使用原生仓储读写，外键约束阻止删除仍有端口引用的组。

use super::Repository;
use crate::{Database, PortGroup, PortGroupInput, write_queue::Lane};
use anyhow::{Result, ensure};
use sqlx::Row;

const LIST: &str = "SELECT id,name,enabled,scope,assignee,endpoint_id FROM ingress_port_groups ORDER BY name,id LIMIT 256";
const GROUP_TALLY: &str = "SELECT CAST(COUNT(*) AS BIGINT) FROM ingress_port_groups";
const MYSQL_GROUP_TALLY: &str = "SELECT CAST(COUNT(*) AS SIGNED) FROM ingress_port_groups";
const LOCK_GROUP_CREATION: &str =
    "SELECT pool_required FROM ingress_port_policy WHERE id=1 FOR UPDATE";
const GROUP_ACCESS: &str = "SELECT scope,assignee,endpoint_id FROM ingress_port_groups WHERE id=?";
const LOCK_GROUP: &str =
    "SELECT scope,assignee,endpoint_id FROM ingress_port_groups WHERE id=? FOR UPDATE";
const REVOKE_WEB_GRANTS: &str = "DELETE FROM public_web_port_grants
    WHERE port IN (SELECT port FROM ingress_port_pool WHERE group_id=?)";
const ADD: &str = "INSERT INTO ingress_port_groups(id,name,enabled,scope,assignee,endpoint_id) VALUES(?,?,?,?,?,?)";
const EDIT: &str =
    "UPDATE ingress_port_groups SET name=?,enabled=?,scope=?,assignee=?,endpoint_id=? WHERE id=?";
const REMOVE: &str = "DELETE FROM ingress_port_groups WHERE id=?";

type GroupRow = (String, String, i64, String, String, Option<String>);

enum Change<'a> {
    Add {
        config: &'a PortGroupInput,
        limit: usize,
    },
    Edit(&'a PortGroupInput),
    Remove,
}

impl Repository {
    pub(crate) async fn port_groups(&self) -> Result<Vec<PortGroup>> {
        let rows: Vec<GroupRow> = match self {
            Self::Sqlite(repository) => sqlx::query_as(LIST).fetch_all(&repository.read).await?,
            Self::Postgres(repository) => sqlx::query_as(LIST).fetch_all(&repository.pool).await?,
            Self::Mysql(repository) => {
                sqlx::query(LIST)
                    .fetch_all(&repository.pool)
                    .await?
                    .into_iter()
                    .map(|row| {
                        // 二进制排序规则的文本字段仍按 UTF-8 解码。
                        Ok((
                            row.try_get_unchecked(0)?,
                            row.try_get_unchecked(1)?,
                            row.try_get(2)?,
                            row.try_get_unchecked(3)?,
                            row.try_get_unchecked(4)?,
                            row.try_get(5)?,
                        ))
                    })
                    .collect::<sqlx::Result<_>>()?
            }
        };
        rows.into_iter()
            .map(|row| PortGroup::from_storage(row).map_err(Into::into))
            .collect()
    }

    pub(crate) async fn add_port_group(
        &self,
        database: &Database,
        id: &str,
        config: &PortGroupInput,
        limit: usize,
    ) -> Result<()> {
        self.change(database, id, Change::Add { config, limit })
            .await?;
        Ok(())
    }

    pub(crate) async fn edit_port_group(
        &self,
        database: &Database,
        id: &str,
        config: &PortGroupInput,
    ) -> Result<bool> {
        self.change(database, id, Change::Edit(config)).await
    }

    pub(crate) async fn remove_port_group(&self, database: &Database, id: &str) -> Result<bool> {
        self.change(database, id, Change::Remove).await
    }
}

// 三种连接统一执行端口组的事务顺序，语句参数使用各驱动原生类型。
macro_rules! write_group {
    ($connect:expr, $db:ident, $id:ident, $change:ident, $tally:expr, $external:expr) => {{
        let admitted = $db.admit(Lane::Management, $connect).await?;
        // 事务中途失败时，先安排回滚再释放 SQLite 写入许可。
        let permit = admitted.1;
        let mut transaction = admitted.0;
        let changed = match $change {
            Change::Add { config, limit } => {
                // 外部数据库在统计前锁住策略行，使多实例创建共用数量上限。
                if $external {
                    sqlx::query_scalar::<_, i64>(LOCK_GROUP_CREATION)
                        .fetch_one(&mut *transaction)
                        .await?;
                }
                let count = sqlx::query_scalar::<_, i64>($tally)
                    .fetch_one(&mut *transaction)
                    .await?;
                ensure!(count < limit as i64, "端口组数量已达上限");
                sqlx::query(sqlx::AssertSqlSafe($db.sql(ADD)))
                    .bind($id)
                    .bind(config.name.trim())
                    .bind(i64::from(config.enabled))
                    .bind(config.scope.name())
                    .bind(&config.assignee)
                    .bind(&config.endpoint_id)
                    .execute(&mut *transaction)
                    .await?;
                true
            }
            Change::Edit(config) => {
                let current = $db.sql(if $external { LOCK_GROUP } else { GROUP_ACCESS });
                let previous = sqlx::query(sqlx::AssertSqlSafe(&*current))
                    .bind($id)
                    .fetch_optional(&mut *transaction)
                    .await?;
                if let Some(row) = &previous {
                    // 明确更改授权范围或对象时同步撤销旧共享授权，仅改名或暂停使用时保留。
                    if row.try_get_unchecked::<String, _>("scope")? != config.scope.name()
                        || row.try_get_unchecked::<String, _>("assignee")? != config.assignee
                        || row.try_get::<Option<String>, _>("endpoint_id")? != config.endpoint_id
                    {
                        sqlx::query(sqlx::AssertSqlSafe($db.sql(REVOKE_WEB_GRANTS)))
                            .bind($id)
                            .execute(&mut *transaction)
                            .await?;
                    }
                    sqlx::query(sqlx::AssertSqlSafe($db.sql(EDIT)))
                        .bind(config.name.trim())
                        .bind(i64::from(config.enabled))
                        .bind(config.scope.name())
                        .bind(&config.assignee)
                        .bind(&config.endpoint_id)
                        .bind($id)
                        .execute(&mut *transaction)
                        .await?;
                }
                previous.is_some()
            }
            Change::Remove => {
                sqlx::query(sqlx::AssertSqlSafe($db.sql(REMOVE)))
                    .bind($id)
                    .execute(&mut *transaction)
                    .await?
                    .rows_affected()
                    == 1
            }
        };
        transaction.commit().await?;
        drop(permit);
        Ok(changed)
    }};
}

impl Repository {
    async fn change(&self, database: &Database, id: &str, change: Change<'_>) -> Result<bool> {
        match self {
            Self::Sqlite(repository) => write_group!(
                repository.write.begin_with("BEGIN IMMEDIATE"),
                database,
                id,
                change,
                GROUP_TALLY,
                false
            ),
            Self::Postgres(repository) => write_group!(
                repository.pool.begin(),
                database,
                id,
                change,
                GROUP_TALLY,
                true
            ),
            Self::Mysql(repository) => write_group!(
                repository.pool.begin(),
                database,
                id,
                change,
                MYSQL_GROUP_TALLY,
                true
            ),
        }
    }
}
