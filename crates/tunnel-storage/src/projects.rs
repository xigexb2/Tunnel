//! 项目资源沿用账号归属键，成员与服务账号独立授权。

use crate::Database;
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::{Any, FromRow, Transaction};
use uuid::Uuid;

mod grants;
pub use grants::{ProjectMember, ServiceAccount};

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

#[derive(FromRow, Serialize)]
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
        Ok(sqlx::query_as(&self.sql(
            "SELECT p.id,p.owner,p.name,m.role FROM projects p JOIN project_members m \
             ON m.project=p.id WHERE m.username=? ORDER BY p.name,p.id LIMIT 512",
        ))
        .bind(username)
        .fetch_all(self.read_pool())
        .await?)
    }

    pub async fn project_scope(&self, id: &str, username: &str) -> Result<Option<ProjectScope>> {
        let row: Option<(String, String)> = sqlx::query_as(&self.sql(
            "SELECT p.owner,m.role FROM projects p JOIN project_members m \
             ON m.project=p.id WHERE p.id=? AND m.username=?",
        ))
        .bind(id)
        .bind(username)
        .fetch_optional(self.read_pool())
        .await?;
        Ok(row.map(|(owner, role)| ProjectScope {
            project: id.to_owned(),
            owner,
            role,
        }))
    }

    /// 已有个人资产继续使用原账号归属，团队新建独立的内部资源主体。
    pub async fn create_project(&self, username: &str, name: &str) -> Result<Project> {
        validate_name(name)?;
        let id = Uuid::new_v4();
        let owner = format!("p-{}", id.simple());
        let id = id.to_string();
        let mut tx = self.begin_write().await?;
        sqlx::query(&self.sql("UPDATE accounts SET role=role WHERE username=?"))
            .bind(username)
            .execute(&mut **tx)
            .await?;
        let count: i64 = sqlx::query_scalar(
            &self.sql("SELECT COUNT(*) FROM project_members WHERE username=? AND role='owner'"),
        )
        .bind(username)
        .fetch_one(&mut **tx)
        .await?;
        ensure!(count < MAX_PROJECTS, "个人创建的项目数已达上限");
        sqlx::query(&self.sql(
            "INSERT INTO accounts(username,role,password,must_change) VALUES(?,'project','-',0)",
        ))
        .bind(&owner)
        .execute(&mut **tx)
        .await?;
        sqlx::query(&self.sql("INSERT INTO projects(id,owner,name,revision) VALUES(?,?,?,0)"))
            .bind(&id)
            .bind(&owner)
            .bind(name)
            .execute(&mut **tx)
            .await?;
        sqlx::query(
            &self.sql("INSERT INTO project_members(project,username,role) VALUES(?,?,'owner')"),
        )
        .bind(&id)
        .bind(username)
        .execute(&mut **tx)
        .await?;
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
        tx: &mut Transaction<'_, Any>,
        project: &str,
        actor: &str,
    ) -> Result<bool> {
        Ok(sqlx::query(&self.sql(
            "UPDATE projects SET revision=revision+1 WHERE id=? AND EXISTS (\
             SELECT 1 FROM project_members m WHERE m.project=projects.id AND m.username=? AND m.role='owner')",
        ))
        .bind(project)
        .bind(actor)
        .execute(&mut **tx)
        .await?
        .rows_affected() == 1)
    }
}

fn validate_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= 240 && !name.chars().any(char::is_control),
        "项目或服务账号名称无效"
    );
    Ok(())
}
