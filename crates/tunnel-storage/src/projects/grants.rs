//! 成员权限和机器凭据都依赖当前项目记录，不依赖浏览器会话缓存。

use super::{Database, ProjectScope, validate_name};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::FromRow;
use uuid::Uuid;

const MAX_MEMBERS: i64 = 128;
const MAX_SERVICES: i64 = 64;

#[derive(FromRow, Serialize)]
pub struct ProjectMember {
    pub username: String,
    pub role: String,
}

#[derive(FromRow, Serialize)]
pub struct ServiceAccount {
    pub id: String,
    pub name: String,
    pub role: String,
    pub created_at: i64,
    pub revoked: i64,
}

impl Database {
    pub async fn project_members(&self, project: &str) -> Result<Vec<ProjectMember>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT username,role FROM project_members WHERE project=? ORDER BY username LIMIT 128",
        ))
        .bind(project)
        .fetch_all(self.read_pool())
        .await?)
    }

    pub async fn set_project_member(
        &self,
        project: &str,
        actor: &str,
        member: &str,
        role: Option<&str>,
    ) -> Result<bool> {
        let mut tx = self.begin_write().await?;
        if !self.lock_project_owner(&mut tx, project, actor).await? {
            return Ok(false);
        }
        let previous: Option<String> = sqlx::query_scalar(
            &self.sql("SELECT role FROM project_members WHERE project=? AND username=?"),
        )
        .bind(project)
        .bind(member)
        .fetch_optional(&mut **tx)
        .await?;
        ensure!(
            previous.as_deref() != Some("owner"),
            "不能变更项目所有者成员记录"
        );
        match role {
            None => {
                sqlx::query(
                    &self.sql("DELETE FROM project_members WHERE project=? AND username=?"),
                )
                .bind(project)
                .bind(member)
                .execute(&mut **tx)
                .await?;
            }
            Some(role) => {
                ensure!(matches!(role, "editor" | "viewer"), "成员角色无效");
                if previous.is_none() {
                    let count: i64 = sqlx::query_scalar(
                        &self.sql("SELECT COUNT(*) FROM project_members WHERE project=?"),
                    )
                    .bind(project)
                    .fetch_one(&mut **tx)
                    .await?;
                    ensure!(count < MAX_MEMBERS, "项目成员数已达上限");
                    let inserted = sqlx::query(&self.sql(
                        "INSERT INTO project_members(project,username,role) SELECT ?,username,? FROM accounts \
                         WHERE username=? AND role IN ('admin','maintainer','operator','viewer')",
                    )).bind(project).bind(role).bind(member).execute(&mut **tx).await?;
                    ensure!(inserted.rows_affected() == 1, "成员账号不存在");
                } else {
                    sqlx::query(
                        &self.sql(
                            "UPDATE project_members SET role=? WHERE project=? AND username=?",
                        ),
                    )
                    .bind(role)
                    .bind(project)
                    .bind(member)
                    .execute(&mut **tx)
                    .await?;
                }
            }
        }
        tx.commit().await?;
        Ok(true)
    }

    pub async fn project_services(&self, project: &str) -> Result<Vec<ServiceAccount>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT id,name,role,created_at,revoked FROM project_service_accounts \
             WHERE project=? ORDER BY created_at DESC,id LIMIT 128",
        ))
        .bind(project)
        .fetch_all(self.read_pool())
        .await?)
    }

    pub async fn create_project_service(
        &self,
        project: &str,
        actor: &str,
        name: &str,
        role: &str,
    ) -> Result<Option<(ServiceAccount, String)>> {
        validate_name(name)?;
        ensure!(matches!(role, "viewer" | "editor"), "服务账号角色无效");
        let mut tx = self.begin_write().await?;
        if !self.lock_project_owner(&mut tx, project, actor).await? {
            return Ok(None);
        }
        let count: i64 = sqlx::query_scalar(
            &self
                .sql("SELECT COUNT(*) FROM project_service_accounts WHERE project=? AND revoked=0"),
        )
        .bind(project)
        .fetch_one(&mut **tx)
        .await?;
        ensure!(count < MAX_SERVICES, "项目可用服务账号数已达上限");
        let token = tunnel_pki::random_secret();
        let service = ServiceAccount {
            id: Uuid::new_v4().to_string(),
            name: name.to_owned(),
            role: role.to_owned(),
            created_at: tunnel_pki::now(),
            revoked: 0,
        };
        sqlx::query(&self.sql(
            "INSERT INTO project_service_accounts(id,project,name,role,digest,created_at,revoked) VALUES(?,?,?,?,?,?,0)",
        )).bind(&service.id).bind(project).bind(name).bind(role)
            .bind(tunnel_pki::fingerprint(token.as_bytes())).bind(service.created_at)
            .execute(&mut **tx).await?;
        tx.commit().await?;
        Ok(Some((service, token)))
    }

    pub async fn revoke_project_service(
        &self,
        project: &str,
        actor: &str,
        id: &str,
    ) -> Result<bool> {
        let mut tx = self.begin_write().await?;
        if !self.lock_project_owner(&mut tx, project, actor).await? {
            return Ok(false);
        }
        let exists: Option<String> = sqlx::query_scalar(
            &self.sql("SELECT id FROM project_service_accounts WHERE project=? AND id=?"),
        )
        .bind(project)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;
        if exists.is_none() {
            return Ok(false);
        }
        sqlx::query(
            &self.sql("UPDATE project_service_accounts SET revoked=1 WHERE project=? AND id=?"),
        )
        .bind(project)
        .bind(id)
        .execute(&mut **tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// 只返回尚未撤销凭据绑定的项目，不创建额外的长期管理会话。
    pub async fn project_service_scope(&self, digest: &str) -> Result<Option<ProjectScope>> {
        let row: Option<(String, String, String)> = sqlx::query_as(&self.sql(
            "SELECT p.id,p.owner,s.role FROM project_service_accounts s JOIN projects p ON p.id=s.project \
             WHERE s.digest=? AND s.revoked=0",
        )).bind(digest).fetch_optional(self.read_pool()).await?;
        Ok(row.map(|(project, owner, role)| ProjectScope {
            project,
            owner,
            role,
        }))
    }
}
