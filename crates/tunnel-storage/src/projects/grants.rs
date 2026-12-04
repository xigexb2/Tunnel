//! 成员权限和机器凭据都依赖当前项目记录，不依赖浏览器会话缓存。

use super::{Database, ProjectError, ProjectScope, validate_name};
use crate::repository::{native_read, native_transaction};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::Row;
use uuid::Uuid;

const MAX_MEMBERS: i64 = 128;
const MAX_SERVICES: i64 = 64;

#[derive(Serialize)]
pub struct ProjectMember {
    pub username: String,
    pub role: String,
}

#[derive(Serialize)]
pub struct ServiceAccount {
    pub id: String,
    pub name: String,
    pub role: String,
    pub created_at: i64,
    pub revoked: i64,
}

impl Database {
    pub async fn project_members(&self, project: &str) -> Result<Vec<ProjectMember>> {
        let statement = self.sql(
            "SELECT username,role FROM project_members WHERE project=? ORDER BY username LIMIT 128",
        );
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(project)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    // MySQL 的二进制排序规则仍使用 UTF-8 文本解码。
                    Ok(ProjectMember {
                        username: row.try_get_unchecked("username")?,
                        role: row.try_get_unchecked("role")?,
                    })
                })
                .collect::<sqlx::Result<_>>()?
        }))
    }

    pub async fn set_project_member(
        &self,
        project: &str,
        actor: &str,
        member: &str,
        role: Option<&str>,
    ) -> Result<bool> {
        let mut tx = self.begin_native_write().await?;
        if !self.lock_project_owner(&mut tx, project, actor).await? {
            return Ok(false);
        }
        native_transaction!(&mut tx, connection, {
            let previous: Option<String> = sqlx::query(sqlx::AssertSqlSafe(
                self.sql("SELECT role FROM project_members WHERE project=? AND username=?"),
            ))
            .bind(project)
            .bind(member)
            .fetch_optional(&mut *connection)
            .await?
            .map(|row| row.try_get_unchecked("role"))
            .transpose()?;
            ensure!(
                previous.as_deref() != Some("owner"),
                ProjectError::OwnerImmutable
            );
            match role {
                None => {
                    sqlx::query(sqlx::AssertSqlSafe(
                        self.sql("DELETE FROM project_members WHERE project=? AND username=?"),
                    ))
                    .bind(project)
                    .bind(member)
                    .execute(&mut *connection)
                    .await?;
                }
                Some(role) => {
                    ensure!(matches!(role, "editor" | "viewer"), "成员角色无效");
                    if previous.is_none() {
                        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(
                            &*self.native_count_sql("FROM project_members WHERE project=?"),
                        ))
                        .bind(project)
                        .fetch_one(&mut *connection)
                        .await?;
                        ensure!(count < MAX_MEMBERS, ProjectError::MemberLimit);
                        let inserted = sqlx::query(sqlx::AssertSqlSafe(self.sql(
                            "INSERT INTO project_members(project,username,role) SELECT ?,username,? FROM accounts \
                             WHERE username=? AND role IN ('admin','maintainer','operator','viewer')",
                        ))).bind(project).bind(role).bind(member).execute(&mut *connection).await?;
                        ensure!(inserted.rows_affected() == 1, ProjectError::MemberMissing);
                    } else {
                        sqlx::query(sqlx::AssertSqlSafe(self.sql(
                            "UPDATE project_members SET role=? WHERE project=? AND username=?",
                        )))
                        .bind(role)
                        .bind(project)
                        .bind(member)
                        .execute(&mut *connection)
                        .await?;
                    }
                }
            }
        });
        tx.commit().await?;
        Ok(true)
    }

    pub async fn project_services(&self, project: &str) -> Result<Vec<ServiceAccount>> {
        let statement = self.sql(
            "SELECT id,name,role,created_at,revoked FROM project_service_accounts \
             WHERE project=? ORDER BY created_at DESC,id LIMIT 128",
        );
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(project)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    Ok(ServiceAccount {
                        id: row.try_get_unchecked("id")?,
                        name: row.try_get_unchecked("name")?,
                        role: row.try_get_unchecked("role")?,
                        created_at: row.try_get("created_at")?,
                        revoked: row.try_get("revoked")?,
                    })
                })
                .collect::<sqlx::Result<_>>()?
        }))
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
        let mut tx = self.begin_native_write().await?;
        if !self.lock_project_owner(&mut tx, project, actor).await? {
            return Ok(None);
        }
        let (service, token) = native_transaction!(&mut tx, connection, {
            let count: i64 =
                sqlx::query_scalar(sqlx::AssertSqlSafe(&*self.native_count_sql(
                    "FROM project_service_accounts WHERE project=? AND revoked=0",
                )))
                .bind(project)
                .fetch_one(&mut *connection)
                .await?;
            ensure!(count < MAX_SERVICES, ProjectError::ServiceLimit);
            let token = tunnel_pki::random_secret();
            let service = ServiceAccount {
                id: Uuid::new_v4().to_string(),
                name: name.to_owned(),
                role: role.to_owned(),
                created_at: tunnel_pki::now(),
                revoked: 0,
            };
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO project_service_accounts(id,project,name,role,digest,created_at,revoked) VALUES(?,?,?,?,?,?,0)",
            ))).bind(&service.id).bind(project).bind(name).bind(role)
                .bind(tunnel_pki::fingerprint(token.as_bytes())).bind(service.created_at)
                .execute(&mut *connection).await?;
            (service, token)
        });
        tx.commit().await?;
        Ok(Some((service, token)))
    }

    pub async fn revoke_project_service(
        &self,
        project: &str,
        actor: &str,
        id: &str,
    ) -> Result<bool> {
        let mut tx = self.begin_native_write().await?;
        if !self.lock_project_owner(&mut tx, project, actor).await? {
            return Ok(false);
        }
        native_transaction!(&mut tx, connection, {
            let exists = sqlx::query(sqlx::AssertSqlSafe(
                self.sql("SELECT 1 FROM project_service_accounts WHERE project=? AND id=?"),
            ))
            .bind(project)
            .bind(id)
            .fetch_optional(&mut *connection)
            .await?
            .is_some();
            if !exists {
                return Ok(false);
            }
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE project_service_accounts SET revoked=1 WHERE project=? AND id=?",
            )))
            .bind(project)
            .bind(id)
            .execute(&mut *connection)
            .await?;
        });
        tx.commit().await?;
        Ok(true)
    }

    /// 只返回尚未撤销凭据绑定的项目，不创建额外的长期管理会话。
    pub async fn project_service_scope(&self, digest: &str) -> Result<Option<ProjectScope>> {
        let statement = self.sql(
            "SELECT p.id,p.owner,s.role FROM project_service_accounts s JOIN projects p ON p.id=s.project \
             WHERE s.digest=? AND s.revoked=0",
        );
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(digest)
                .fetch_optional(pool)
                .await?
                .map(|row| -> sqlx::Result<_> {
                    Ok(ProjectScope {
                        project: row.try_get_unchecked("id")?,
                        owner: row.try_get_unchecked("owner")?,
                        role: row.try_get_unchecked("role")?,
                    })
                })
                .transpose()?
        }))
    }
}
