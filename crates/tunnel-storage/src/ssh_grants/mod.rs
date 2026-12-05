//! SSH 反向网关的平台身份与固定端口授权。

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::{
    Database,
    repository::{NativeTransaction, native_read, native_transaction, native_write},
    write_queue::Lane,
};

pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS ssh_gateway_identities (
        owner VARCHAR(40) NOT NULL PRIMARY KEY, public_key VARCHAR(96) NOT NULL UNIQUE,
        revision VARCHAR(36) NOT NULL, FOREIGN KEY(owner) REFERENCES accounts(username) ON DELETE CASCADE
    )",
    "CREATE TABLE IF NOT EXISTS ssh_gateway_ports (
        port BIGINT NOT NULL PRIMARY KEY, owner VARCHAR(40) NOT NULL,
        FOREIGN KEY(owner) REFERENCES ssh_gateway_identities(owner) ON DELETE CASCADE
    )",
];

const MAX_PORTS_PER_IDENTITY: usize = 16;
const MAX_PORT_GRANTS: i64 = 4096;
const KEY_PREFIX: &[u8] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";

const LIST: &str = "SELECT k.owner,k.public_key,k.revision,g.port
    FROM ssh_gateway_identities k JOIN ssh_gateway_ports g ON g.owner=k.owner
    ORDER BY k.owner,g.port LIMIT 4097";
const ACTIVE: &str = "SELECT k.owner,k.public_key,k.revision,g.port FROM ssh_gateway_identities k
    JOIN accounts a ON a.username=k.owner JOIN ssh_gateway_ports g ON g.owner=k.owner
    LEFT JOIN account_access_state s ON s.owner=a.username
    JOIN ingress_port_pool p ON p.port=g.port
    JOIN ingress_port_groups b ON b.id=p.group_id
    WHERE a.role IN ('admin','maintainer','operator') AND a.must_change=0 AND COALESCE(s.enabled,1)=1
    AND p.enabled=1 AND b.enabled=1 AND (b.scope='global' OR (b.scope='account' AND b.assignee=k.owner))
    ORDER BY k.owner,g.port LIMIT 4097";

/// 账号的 SSH 反向监听公钥、允许端口和授权版本
#[derive(Serialize)]
pub struct SshIdentity {
    pub owner: String,
    pub public_key: String,
    pub revision: Uuid,
    pub ports: Vec<u16>,
}

/// 保存 SSH 反向监听授权的管理参数
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshIdentityInput {
    pub public_key: String,
    pub ports: Vec<u16>,
    pub expected_revision: Option<Uuid>,
}

/// 保存 SSH 授权后的结果，区分版本冲突、账号限制和端口限制
pub enum SshIdentityChange {
    Applied(SshIdentity),
    Conflict,
    Ineligible,
    PortDenied,
}

/// 规范化 OpenSSH 公钥文本，注释不参与身份比较。
fn canonical_key(text: &str) -> Result<String> {
    ensure!(text.len() <= 1024, "SSH 公钥超出大小限制");
    let mut fields = text.split_whitespace();
    ensure!(fields.next() == Some("ssh-ed25519"), "SSH 公钥须为 Ed25519");
    let encoded = fields.next().context("SSH 公钥缺少密钥内容")?;
    let binary = STANDARD.decode(encoded).context("SSH 公钥编码无效")?;
    ensure!(
        binary.len() == KEY_PREFIX.len() + 32 && binary.starts_with(KEY_PREFIX),
        "SSH Ed25519 公钥格式无效"
    );
    Ok(format!("ssh-ed25519 {}", STANDARD.encode(binary)))
}

impl Database {
    /// 活动快照按当前账号角色及端口组状态过滤，撤权无需修改网关配置。
    pub async fn ssh_gateway_identities(&self, active_only: bool) -> Result<Vec<SshIdentity>> {
        let statement = if active_only { ACTIVE } else { LIST };
        let rows: Vec<(String, String, String, i64)> = native_read!(self, pool, {
            sqlx::query(statement)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    // MySQL 的二进制排序规则仍使用 UTF-8 文本解码。
                    Ok((
                        row.try_get_unchecked("owner")?,
                        row.try_get_unchecked("public_key")?,
                        row.try_get_unchecked("revision")?,
                        row.try_get("port")?,
                    ))
                })
                .collect::<sqlx::Result<_>>()?
        });
        ensure!(rows.len() as i64 <= MAX_PORT_GRANTS, "SSH 网关授权数量超限");
        let mut identities: Vec<SshIdentity> = Vec::new();
        for (owner, public_key, revision, port) in rows {
            let port = u16::try_from(port)?;
            if let Some(identity) = identities.last_mut().filter(|item| item.owner == owner) {
                identity.ports.push(port);
                continue;
            }
            identities.push(SshIdentity {
                owner,
                public_key,
                revision: revision.parse()?,
                ports: vec![port],
            });
        }
        Ok(identities)
    }

    /// 校验账号、公钥、端口以及期望版本后保存授权
    pub async fn set_ssh_gateway_identity(
        &self,
        owner: &str,
        input: SshIdentityInput,
    ) -> Result<SshIdentityChange> {
        let public_key = canonical_key(&input.public_key)?;
        let mut ports = input.ports;
        ensure!(
            (1..=MAX_PORTS_PER_IDENTITY).contains(&ports.len()) && !ports.contains(&0),
            "SSH 身份须授权 1 至 16 个非零端口"
        );
        ports.sort_unstable();
        ensure!(
            ports.windows(2).all(|pair| pair[0] != pair[1]),
            "SSH 端口重复"
        );
        let revision = Uuid::new_v4();
        let mut tx = self.begin_native_write().await?;
        // 以现有端口策略行串行化授权写入，并与端口组策略达成一致。
        native_transaction!(&mut tx, connection, {
            sqlx::query("UPDATE ingress_port_policy SET pool_required=pool_required WHERE id=1")
                .execute(connection)
                .await?;
        });
        if !can_configure(&mut tx, self, owner).await? {
            return Ok(SshIdentityChange::Ineligible);
        }
        let affected = self
            .store_ssh_identity(
                &mut tx,
                owner,
                &public_key,
                revision,
                input.expected_revision,
            )
            .await;
        if !applied(affected)? {
            return Ok(SshIdentityChange::Conflict);
        }
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("DELETE FROM ssh_gateway_ports WHERE owner=?"),
            ))
            .bind(owner)
            .execute(&mut *connection)
            .await?;
            let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(
                &*self.native_count_sql("FROM ssh_gateway_ports"),
            ))
            .fetch_one(&mut *connection)
            .await?;
            ensure!(
                count + ports.len() as i64 <= MAX_PORT_GRANTS,
                "SSH 网关授权数量超限"
            );
            for port in &ports {
                let registered: Option<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(self.sql(
                    "SELECT p.port FROM ingress_port_pool p
                        JOIN ingress_port_groups b ON b.id=p.group_id
                        WHERE p.port=? AND p.enabled=1 AND b.enabled=1
                        AND (b.scope='global' OR (b.scope='account' AND b.assignee=?))",
                )))
                .bind(i64::from(*port))
                .bind(owner)
                .fetch_optional(&mut *connection)
                .await?;
                if registered.is_none() {
                    return Ok(SshIdentityChange::PortDenied);
                }
                let result = sqlx::query(sqlx::AssertSqlSafe(
                    self.sql("INSERT INTO ssh_gateway_ports(port,owner) VALUES(?,?)"),
                ))
                .bind(i64::from(*port))
                .bind(owner)
                .execute(&mut *connection)
                .await
                .map(|result| result.rows_affected());
                if !applied(result)? {
                    return Ok(SshIdentityChange::Conflict);
                }
            }
        });
        tx.commit().await?;
        Ok(SshIdentityChange::Applied(SshIdentity {
            owner: owner.to_owned(),
            public_key,
            revision,
            ports,
        }))
    }

    async fn store_ssh_identity(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        key: &str,
        revision: Uuid,
        expected: Option<Uuid>,
    ) -> std::result::Result<u64, sqlx::Error> {
        native_transaction!(tx, connection, {
            if let Some(expected) = expected {
                sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE ssh_gateway_identities SET public_key=?,revision=? WHERE owner=? AND revision=?")))
                .bind(key)
                .bind(revision.to_string())
                .bind(owner)
                .bind(expected.to_string())
                .execute(connection)
                .await.map(|result| result.rows_affected())
            } else {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "INSERT INTO ssh_gateway_identities(owner,public_key,revision) VALUES(?,?,?)",
                )))
                .bind(owner)
                .bind(key)
                .bind(revision.to_string())
                .execute(connection)
                .await
                .map(|result| result.rows_affected())
            }
        })
    }

    /// 比较管理台所见版本后撤权，数据库同时释放端口归属。
    pub async fn revoke_ssh_gateway_identity(&self, owner: &str, expected: Uuid) -> Result<bool> {
        native_write!(self, Lane::Management, connection, {
            let removed = sqlx::query(sqlx::AssertSqlSafe(
                self.sql("DELETE FROM ssh_gateway_identities WHERE owner=? AND revision=?"),
            ))
            .bind(owner)
            .bind(expected.to_string())
            .execute(connection)
            .await?;
            Ok(removed.rows_affected() == 1)
        })
    }
}

async fn can_configure(tx: &mut NativeTransaction, db: &Database, owner: &str) -> Result<bool> {
    let statement = db.sql(
        "SELECT 1 FROM accounts a LEFT JOIN account_access_state s ON s.owner=a.username \
         WHERE a.username=? AND a.role IN ('admin','maintainer','operator') \
         AND a.must_change=0 AND COALESCE(s.enabled,1)=1",
    );
    Ok(native_transaction!(tx, connection, {
        sqlx::query(sqlx::AssertSqlSafe(&*statement))
            .bind(owner)
            .fetch_optional(connection)
            .await?
            .is_some()
    }))
}

fn applied(result: std::result::Result<u64, sqlx::Error>) -> Result<bool> {
    match result {
        Ok(value) => Ok(value == 1),
        Err(error)
            if error
                .as_database_error()
                .is_some_and(|error| error.is_unique_violation()) =>
        {
            Ok(false)
        }
        Err(error) => Err(error.into()),
    }
}
