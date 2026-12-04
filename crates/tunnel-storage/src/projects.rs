//! 项目资源沿用账号归属键，成员与服务账号独立授权。

use crate::{
    Database,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::Row;
use uuid::Uuid;

mod grants;
pub use grants::{ProjectMember, ServiceAccount};

/// 保存项目及其授权时，调用方可以直接解释这些业务约束。
#[derive(Clone, Copy, Debug)]
pub enum ProjectError {
    ProjectLimit,
    MemberLimit,
    ServiceLimit,
    MemberMissing,
    OwnerImmutable,
}

impl ProjectError {
    pub const fn message(self) -> &'static str {
        match self {
            Self::ProjectLimit => "已达到个人可创建的项目数量上限",
            Self::MemberLimit => "项目成员已达上限，请先移除不再使用的成员",
            Self::ServiceLimit => "可用服务账号已达上限，请先撤销不再使用的凭据",
            Self::MemberMissing => "找不到成员账号，请确认账号已创建且名称正确",
            Self::OwnerImmutable => "项目所有者的角色不能修改或移除",
        }
    }
}

impl std::fmt::Display for ProjectError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for ProjectError {}

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS projects (
    id VARCHAR(36) PRIMARY KEY, owner VARCHAR(40) NOT NULL UNIQUE,
    name VARCHAR(240) NOT NULL, revision BIGINT NOT NULL,
    FOREIGN KEY(owner) REFERENCES accounts(username)
);
CREATE TABLE IF NOT EXISTS project_members (
    project VARCHAR(36) NOT NULL, username VARCHAR(40) NOT NULL, role VARCHAR(16) NOT NULL,
    PRIMARY KEY(project,username), FOREIGN KEY(project) REFERENCES projects(id),
    FOREIGN KEY(username) REFERENCES accounts(username)
);
CREATE TABLE IF NOT EXISTS project_service_accounts (
    id VARCHAR(36) PRIMARY KEY, project VARCHAR(36) NOT NULL,
    name VARCHAR(240) NOT NULL, role VARCHAR(16) NOT NULL,
    digest VARCHAR(64) NOT NULL UNIQUE, created_at BIGINT NOT NULL, revoked BIGINT NOT NULL,
    FOREIGN KEY(project) REFERENCES projects(id)
);
"#;

const MAX_PROJECTS: i64 = 128;

#[derive(Serialize)]
pub struct Project {
    pub id: String,
    pub owner: String,
    pub name: String,
    pub role: String,
}

pub struct ProjectScope {
    pub project: String,
    pub owner: String,
    pub role: String,
}

impl Database {
    pub async fn projects(&self, username: &str) -> Result<Vec<Project>> {
        let statement = self.sql(
            "SELECT p.id,p.owner,p.name,m.role FROM projects p JOIN project_members m \
             ON m.project=p.id WHERE m.username=? ORDER BY p.name,p.id LIMIT 512",
        );
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(username)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    // MySQL 的二进制排序规则仍使用 UTF-8 文本解码。
                    Ok(Project {
                        id: row.try_get_unchecked("id")?,
                        owner: row.try_get_unchecked("owner")?,
                        name: row.try_get_unchecked("name")?,
                        role: row.try_get_unchecked("role")?,
                    })
                })
                .collect::<sqlx::Result<_>>()?
        }))
    }

    pub async fn project_scope(&self, id: &str, username: &str) -> Result<Option<ProjectScope>> {
        let statement = self.sql(
            "SELECT p.owner,m.role FROM projects p JOIN project_members m \
             ON m.project=p.id WHERE p.id=? AND m.username=?",
        );
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(id)
                .bind(username)
                .fetch_optional(pool)
                .await?
                .map(|row| -> sqlx::Result<_> {
                    Ok(ProjectScope {
                        project: id.to_owned(),
                        owner: row.try_get_unchecked("owner")?,
                        role: row.try_get_unchecked("role")?,
                    })
                })
                .transpose()?
        }))
    }

    /// 已有个人资产继续使用原账号归属，团队新建独立的内部资源主体。
    pub async fn create_project(&self, username: &str, name: &str) -> Result<Project> {
        validate_name(name)?;
        let id = Uuid::new_v4();
        let owner = format!("p-{}", id.simple());
        let id = id.to_string();
        let mut tx = self.begin_native_write().await?;
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("UPDATE accounts SET role=role WHERE username=?"),
            ))
            .bind(username)
            .execute(&mut *connection)
            .await?;
            let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(
                &*self.native_count_sql("FROM project_members WHERE username=? AND role='owner'"),
            ))
            .bind(username)
            .fetch_one(&mut *connection)
            .await?;
            ensure!(count < MAX_PROJECTS, ProjectError::ProjectLimit);
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO accounts(username,role,password,must_change) VALUES(?,'project','-',0)",
            )))
            .bind(&owner)
            .execute(&mut *connection)
            .await?;
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO projects(id,owner,name,revision) VALUES(?,?,?,0)",
            )))
            .bind(&id)
            .bind(&owner)
            .bind(name)
            .execute(&mut *connection)
            .await?;
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO project_members(project,username,role) VALUES(?,?,'owner')",
            )))
            .bind(&id)
            .bind(username)
            .execute(&mut *connection)
            .await?;
        });
        tx.commit().await?;
        Ok(Project {
            id,
            owner,
            name: name.to_owned(),
            role: "owner".into(),
        })
    }

    async fn lock_project_owner(
        &self,
        tx: &mut NativeTransaction,
        project: &str,
        actor: &str,
    ) -> Result<bool> {
        let statement = self.sql(
            "UPDATE projects SET revision=revision+1 WHERE id=? AND EXISTS (\
             SELECT 1 FROM project_members m WHERE m.project=projects.id AND m.username=? AND m.role='owner')",
        );
        Ok(native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(project)
                .bind(actor)
                .execute(connection)
                .await?
                .rows_affected()
                == 1
        }))
    }
}

fn validate_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= 240 && !name.chars().any(char::is_control),
        "项目或服务账号名称无效"
    );
    Ok(())
}
