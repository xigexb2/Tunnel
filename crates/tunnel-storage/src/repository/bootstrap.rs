//! 首次部署登记使用原生读写连接和唯一键仲裁。

use super::Repository;
use crate::{Database, database::managed_bootstrap::BootstrapBinding, write_queue::Lane};
use anyhow::{Context, Result, ensure};
use sqlx::Row;

const BINDING: &str =
    "SELECT installation_id,database_nonce,material_digest FROM managed_bootstrap WHERE id=1";
const RESERVE: &str =
    "INSERT INTO managed_bootstrap(id,installation_id,database_nonce) VALUES(1,?,?)";
const COMPLETE: &str = "UPDATE managed_bootstrap SET material_digest=? \
    WHERE id=1 AND installation_id=? AND material_digest IS NULL";
const HAS_EXTERNAL: &str =
    "SELECT EXISTS(SELECT 1 FROM clients) OR EXISTS(SELECT 1 FROM notification_channels)";

macro_rules! write_binding {
    ($database:expr, $connection:ident, $query:expr) => {{
        macro_rules! execute {
            ($pool:expr) => {{
                let admission = $database.admit(Lane::Management, $pool.acquire()).await?;
                let permit = admission.1;
                let mut connection = admission.0;
                let $connection = &mut *connection;
                let result = $query;
                drop(connection);
                drop(permit);
                result
            }};
        }
        match &$database.repository {
            Repository::Sqlite(repository) => execute!(repository.write),
            Repository::Postgres(repository) => execute!(repository.pool),
            Repository::Mysql(repository) => execute!(repository.pool),
        }
    }};
}

impl Database {
    pub async fn bootstrap_binding(&self) -> Result<Option<BootstrapBinding>> {
        Ok(match &self.repository {
            Repository::Sqlite(repository) => {
                sqlx::query_as(BINDING)
                    .fetch_optional(&repository.read)
                    .await?
            }
            Repository::Postgres(repository) => {
                sqlx::query_as(BINDING)
                    .fetch_optional(&repository.pool)
                    .await?
            }
            Repository::Mysql(repository) => sqlx::query(BINDING)
                .fetch_optional(&repository.pool)
                .await?
                .map(|row| {
                    Ok::<_, sqlx::Error>(BootstrapBinding {
                        installation_id: row.try_get_unchecked(0)?,
                        database_nonce: row.try_get_unchecked(1)?,
                        material_digest: row.try_get_unchecked(2)?,
                    })
                })
                .transpose()?,
        })
    }

    /// 每个数据库只允许一个首次部署来源，唯一键处理不同卷并发竞争。
    pub async fn reserve_bootstrap(&self, installation_id: &str) -> Result<BootstrapBinding> {
        if let Some(binding) = self.bootstrap_binding().await? {
            return binding.verify_installation(installation_id);
        }
        let statement = self.sql(RESERVE);
        let nonce = tunnel_pki::random_secret();
        let inserted = write_binding!(
            self,
            connection,
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(installation_id)
                .bind(&nonce)
                .execute(connection)
                .await
                .map(|_| ())
        );
        if let Err(error) = inserted
            && !error
                .as_database_error()
                .is_some_and(|error| error.is_unique_violation())
        {
            return Err(error.into());
        }
        self.bootstrap_binding()
            .await?
            .context("数据库初始化登记丢失")?
            .verify_installation(installation_id)
    }

    /// 首次发布后校验登记指纹，其他数据卷无法替换已登记代次。
    pub async fn finish_bootstrap(&self, installation_id: &str, digest: &str) -> Result<()> {
        let statement = self.sql(COMPLETE);
        write_binding!(
            self,
            connection,
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(digest)
                .bind(installation_id)
                .execute(connection)
                .await
                .map(|_| ())
        )?;
        let binding = self
            .bootstrap_binding()
            .await?
            .context("数据库初始化登记丢失")?;
        ensure!(
            binding.installation_id == installation_id
                && binding.material_digest.as_deref() == Some(digest),
            "托管安全材料与数据库登记不一致，请恢复同一代次"
        );
        Ok(())
    }

    /// 旧数据库已有签发历史或加密配置时继续使用其外部材料。
    pub async fn has_external_security_state(&self) -> Result<bool> {
        Ok(match &self.repository {
            Repository::Sqlite(repository) => {
                sqlx::query_scalar(HAS_EXTERNAL)
                    .fetch_one(&repository.read)
                    .await?
            }
            Repository::Postgres(repository) => {
                sqlx::query_scalar(HAS_EXTERNAL)
                    .fetch_one(&repository.pool)
                    .await?
            }
            Repository::Mysql(repository) => {
                sqlx::query_scalar(HAS_EXTERNAL)
                    .fetch_one(&repository.pool)
                    .await?
            }
        })
    }
}
