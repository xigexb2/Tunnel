//! 账号登录、权限和密码版本使用各数据库的原生连接。

use super::Repository;
use crate::{
    AccessChange, Account, AccountAccessUpdate, Database, accounts::ACCESS_AUDIT, write_queue::Lane,
};
use anyhow::{Context, Result};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use uuid::Uuid;

mod access;
use access::apply_access;

const ACCOUNT: &str = "SELECT a.username,a.role,a.password,a.must_change, \
    COALESCE(s.enabled,1) AS access_enabled,COALESCE(s.revision,0) AS access_revision \
    FROM accounts a LEFT JOIN account_access_state s ON s.owner=a.username \
    WHERE a.username=? AND a.role<>'project'";
const ACCOUNTS: &str = "SELECT a.username,a.role,a.password,a.must_change, \
    COALESCE(s.enabled,1) AS access_enabled,COALESCE(s.revision,0) AS access_revision \
    FROM accounts a LEFT JOIN account_access_state s ON s.owner=a.username \
    WHERE a.role<>'project' ORDER BY a.username LIMIT 500";
const CREATE: &str = "INSERT INTO accounts(username,role,password,must_change) VALUES(?,?,?,?)";
const LOCK: &str = "UPDATE accounts SET role=role WHERE username=? AND role<>'project'";
const UPDATE: &str = "UPDATE accounts SET role=?,password=?,must_change=? WHERE username=?";
const CHANGE_PASSWORD: &str = "UPDATE accounts SET password=?,must_change=0 WHERE username=?";
const REHASH_PASSWORD: &str = "UPDATE accounts SET password=? WHERE username=?";
const DEVICES: &str = "SELECT client_id FROM client_owners WHERE owner=?";
const UPDATE_ACCESS: &str = "UPDATE account_access_state SET enabled=?,revision=? WHERE owner=?";
const INSERT_ACCESS: &str =
    "INSERT INTO account_access_state(owner,enabled,revision) VALUES(?,?,?)";
const LEGACY_PASSWORD: &str = "SELECT password FROM admin WHERE id=1";
const IMPORT_DEVICES: &str = "INSERT INTO client_owners(client_id,owner) SELECT id,'admin' FROM clients d \
    WHERE NOT EXISTS(SELECT 1 FROM client_owners o WHERE o.client_id=d.id)";
const IMPORT_ROUTES: &str = "INSERT INTO account_routes(owner,path,label,kind,provider,visitor,target,enabled) \
    SELECT 'admin',m.path,m.label,m.kind,m.provider,m.visitor,m.target,m.enabled FROM mappings m \
    WHERE NOT EXISTS(SELECT 1 FROM account_routes a WHERE a.owner='admin' AND a.path=m.path)";

macro_rules! account_row {
    ($row:ty, $text_method:ident) => {
        impl FromRow<'_, $row> for Account {
            fn from_row(row: &$row) -> sqlx::Result<Self> {
                Ok(Self {
                    username: row.$text_method("username")?,
                    role: row.$text_method("role")?,
                    password: row.$text_method("password")?,
                    must_change: row.try_get::<i64, _>("must_change")? != 0,
                    enabled: row.try_get::<i64, _>("access_enabled")? != 0,
                    revision: row.try_get("access_revision")?,
                })
            }
        }
    };
}

account_row!(SqliteRow, try_get);
account_row!(PgRow, try_get);
// MySQL 的二进制排序规则文本按原生驱动的 UTF-8 解码处理。
account_row!(MySqlRow, try_get_unchecked);

enum Write<'a> {
    Create {
        owner: &'a str,
        role: &'a str,
        password: &'a str,
        must_change: bool,
    },
    Access {
        owner: &'a str,
        update: AccountAccessUpdate<'a>,
    },
    Password {
        expected: &'a Account,
        password: &'a str,
        reset: bool,
    },
    Import,
}

enum Outcome {
    Done,
    Rejected,
    Access(AccessChange<(Account, Vec<String>)>),
}

impl Repository {
    pub(crate) async fn account(
        &self,
        database: &Database,
        owner: &str,
    ) -> Result<Option<Account>> {
        let sql = database.sql(ACCOUNT);
        Ok(match self {
            Self::Sqlite(repository) => {
                sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                    .bind(owner)
                    .fetch_optional(&repository.read)
                    .await?
            }
            Self::Postgres(repository) => {
                sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                    .bind(owner)
                    .fetch_optional(&repository.pool)
                    .await?
            }
            Self::Mysql(repository) => {
                sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                    .bind(owner)
                    .fetch_optional(&repository.pool)
                    .await?
            }
        })
    }

    pub(crate) async fn accounts(&self) -> Result<Vec<Account>> {
        Ok(match self {
            Self::Sqlite(repository) => {
                sqlx::query_as(ACCOUNTS).fetch_all(&repository.read).await?
            }
            Self::Postgres(repository) => {
                sqlx::query_as(ACCOUNTS).fetch_all(&repository.pool).await?
            }
            Self::Mysql(repository) => sqlx::query_as(ACCOUNTS).fetch_all(&repository.pool).await?,
        })
    }

    pub(crate) async fn legacy_admin_password(&self) -> Result<Option<String>> {
        Ok(match self {
            Self::Sqlite(repository) => {
                sqlx::query_scalar(LEGACY_PASSWORD)
                    .fetch_optional(&repository.read)
                    .await?
            }
            Self::Postgres(repository) => {
                sqlx::query_scalar(LEGACY_PASSWORD)
                    .fetch_optional(&repository.pool)
                    .await?
            }
            Self::Mysql(repository) => sqlx::query(LEGACY_PASSWORD)
                .fetch_optional(&repository.pool)
                .await?
                .map(|row| row.try_get_unchecked(0))
                .transpose()?,
        })
    }

    pub(crate) async fn create_account(
        &self,
        database: &Database,
        owner: &str,
        role: &str,
        password: &str,
        must_change: bool,
    ) -> Result<()> {
        self.write_account(
            database,
            Write::Create {
                owner,
                role,
                password,
                must_change,
            },
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn import_admin_assets(&self, database: &Database) -> Result<()> {
        self.write_account(database, Write::Import).await?;
        Ok(())
    }

    pub(crate) async fn set_account_access(
        &self,
        database: &Database,
        owner: &str,
        update: AccountAccessUpdate<'_>,
    ) -> Result<AccessChange<(Account, Vec<String>)>> {
        match self
            .write_account(database, Write::Access { owner, update })
            .await?
        {
            Outcome::Access(result) => Ok(result),
            _ => unreachable!("账号权限操作返回了其他类型结果"),
        }
    }

    pub(crate) async fn write_password(
        &self,
        database: &Database,
        expected: &Account,
        password: &str,
        reset: bool,
    ) -> Result<bool> {
        Ok(matches!(
            self.write_account(
                database,
                Write::Password {
                    expected,
                    password,
                    reset
                }
            )
            .await?,
            Outcome::Done
        ))
    }
}

macro_rules! lock_account {
    ($db:ident, $tx:ident, $owner:expr) => {{
        sqlx::query(sqlx::AssertSqlSafe($db.sql(LOCK)))
            .bind($owner)
            .execute(&mut *$tx)
            .await?;
        sqlx::query_as::<_, Account>(sqlx::AssertSqlSafe($db.sql(ACCOUNT)))
            .bind($owner)
            .fetch_optional(&mut *$tx)
            .await?
    }};
}

macro_rules! save_access {
    ($db:ident, $tx:ident, $account:ident) => {{
        let revision = $account.revision.checked_add(1).context("账号版本超限")?;
        let affected = sqlx::query(sqlx::AssertSqlSafe($db.sql(UPDATE_ACCESS)))
            .bind(i64::from($account.enabled))
            .bind(revision)
            .bind(&$account.username)
            .execute(&mut *$tx)
            .await?
            .rows_affected();
        if affected == 0 {
            sqlx::query(sqlx::AssertSqlSafe($db.sql(INSERT_ACCESS)))
                .bind(&$account.username)
                .bind(i64::from($account.enabled))
                .bind(revision)
                .execute(&mut *$tx)
                .await?;
        }
        revision
    }};
}

// 三库共用操作顺序，账号行锁覆盖版本校验、更新、设备归属读取与审计。
macro_rules! write_account {
    ($connection:expr, $db:ident, $operation:ident, $text_method:ident) => {{
        let admitted = $db.admit(Lane::Management, $connection).await?;
        let _permit = admitted.1;
        let mut tx = admitted.0;
        let outcome = match $operation {
            Write::Create {
                owner,
                role,
                password,
                must_change,
            } => {
                sqlx::query(sqlx::AssertSqlSafe($db.sql(CREATE)))
                    .bind(owner)
                    .bind(role)
                    .bind(password)
                    .bind(i64::from(must_change))
                    .execute(&mut *tx)
                    .await?;
                Outcome::Done
            }
            Write::Import => {
                sqlx::query(IMPORT_DEVICES).execute(&mut *tx).await?;
                sqlx::query(IMPORT_ROUTES).execute(&mut *tx).await?;
                Outcome::Done
            }
            Write::Access { owner, update } => {
                let Some(account) = lock_account!($db, tx, owner) else {
                    return Ok(Outcome::Access(AccessChange::Missing));
                };
                let (mut account, revoke) = match apply_access(account, &update) {
                    AccessChange::Applied(result) => result,
                    AccessChange::Protected => return Ok(Outcome::Access(AccessChange::Protected)),
                    AccessChange::Conflict => return Ok(Outcome::Access(AccessChange::Conflict)),
                    AccessChange::Missing => return Ok(Outcome::Access(AccessChange::Missing)),
                };
                sqlx::query(sqlx::AssertSqlSafe($db.sql(UPDATE)))
                    .bind(&account.role)
                    .bind(&account.password)
                    .bind(i64::from(account.must_change))
                    .bind(owner)
                    .execute(&mut *tx)
                    .await?;
                account.revision = save_access!($db, tx, account);
                let devices = if revoke {
                    sqlx::query(sqlx::AssertSqlSafe($db.sql(DEVICES)))
                        .bind(owner)
                        .fetch_all(&mut *tx)
                        .await?
                        .into_iter()
                        .map(|row| row.$text_method(0))
                        .collect::<sqlx::Result<_>>()?
                } else {
                    Vec::new()
                };
                let actions = [
                    update.enabled.map(|enabled| {
                        if enabled {
                            "account_enabled"
                        } else {
                            "account_disabled"
                        }
                    }),
                    update.role.map(|_| "account_role_updated"),
                    update.password_hash.map(|_| "account_password_reset"),
                ];
                for action in actions.into_iter().flatten() {
                    sqlx::query(sqlx::AssertSqlSafe($db.sql(ACCESS_AUDIT)))
                        .bind(update.now_ms)
                        .bind(Uuid::new_v4().to_string())
                        .bind(update.actor)
                        .bind(owner)
                        .bind(action)
                        .execute(&mut *tx)
                        .await?;
                }
                Outcome::Access(AccessChange::Applied((account, devices)))
            }
            Write::Password {
                expected,
                password,
                reset,
            } => {
                let Some(current) = lock_account!($db, tx, &expected.username) else {
                    return Ok(Outcome::Rejected);
                };
                if !current.enabled
                    || current.revision != expected.revision
                    || current.password != expected.password
                {
                    return Ok(Outcome::Rejected);
                }
                let statement = if reset {
                    CHANGE_PASSWORD
                } else {
                    REHASH_PASSWORD
                };
                sqlx::query(sqlx::AssertSqlSafe($db.sql(statement)))
                    .bind(password)
                    .bind(&expected.username)
                    .execute(&mut *tx)
                    .await?;
                if reset {
                    save_access!($db, tx, current);
                }
                Outcome::Done
            }
        };
        tx.commit().await?;
        Ok(outcome)
    }};
}

impl Repository {
    async fn write_account(&self, db: &Database, operation: Write<'_>) -> Result<Outcome> {
        match self {
            Self::Sqlite(repository) => write_account!(
                repository.write.begin_with("BEGIN IMMEDIATE"),
                db,
                operation,
                try_get
            ),
            Self::Postgres(repository) => {
                write_account!(repository.pool.begin(), db, operation, try_get)
            }
            Self::Mysql(repository) => {
                write_account!(repository.pool.begin(), db, operation, try_get_unchecked)
            }
        }
    }
}
