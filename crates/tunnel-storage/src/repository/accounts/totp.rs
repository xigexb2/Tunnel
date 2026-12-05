//! 双重验证绑定和恢复码的事务写入
//!
//! 创建时间：2026-12-05T16:01:17+08:00
//! 版本：0.0.1
//! 作者：xigexb

/// 账号行锁保护绑定判空和新增，已绑定时影响行数为零
pub(super) const INSERT_TOTP: &str =
    "INSERT INTO account_totp(owner,generation,sealed_seed,last_counter)
    SELECT ?,?,?,? WHERE NOT EXISTS(SELECT 1 FROM account_totp WHERE owner=?)";
/// 使用新时间步解除原绑定，过滤已用动态码和其他绑定
pub(super) const REMOVE_TOTP: &str = "DELETE FROM account_totp
    WHERE owner=? AND generation=? AND last_counter<?";
/// 成功消费恢复码后删除该码所属绑定，外键级联移除其余码
pub(super) const REMOVE_TOTP_BINDING: &str =
    "DELETE FROM account_totp WHERE owner=? AND generation=?";
/// 与绑定在同一事务内批量写入恢复码摘要
pub(super) const INSERT_RECOVERY: &str =
    "INSERT INTO account_totp_recovery(owner,generation,code_hash) ";

/// 三种数据库复用原生事务与账号行锁，调用方只在返回成功时提交账号修订
macro_rules! apply_totp {
    ($db:ident, $tx:ident, $owner:ident, $change:ident) => {{
        use $crate::accounts::totp::REMOVE_RECOVERY;
        use $crate::repository::accounts::totp::{
            INSERT_RECOVERY, INSERT_TOTP, REMOVE_TOTP, REMOVE_TOTP_BINDING,
        };
        match $change {
            TotpChange::Add {
                generation,
                sealed_seed,
                counter,
                recovery_hashes,
            } => {
                let generation = generation.to_string();
                let inserted = sqlx::query(sqlx::AssertSqlSafe($db.sql(INSERT_TOTP)))
                    .bind($owner)
                    .bind(&generation)
                    .bind(sealed_seed)
                    .bind(counter)
                    .bind($owner)
                    .execute(&mut *$tx)
                    .await?
                    .rows_affected();
                if inserted == 1 {
                    // 同一事务批量写入校验过的摘要，任何写入错误都会回滚绑定。
                    let mut batch = sqlx::QueryBuilder::new(INSERT_RECOVERY);
                    batch.push_values(recovery_hashes, |mut row, hash| {
                        row.push_bind($owner).push_bind(&generation).push_bind(hash);
                    });
                    batch.build().execute(&mut *$tx).await?;
                }
                inserted
            }
            TotpChange::Remove {
                generation,
                counter,
            } => sqlx::query(sqlx::AssertSqlSafe($db.sql(REMOVE_TOTP)))
                .bind($owner)
                .bind(generation.to_string())
                .bind(counter)
                .execute(&mut *$tx)
                .await?
                .rows_affected(),
            TotpChange::Recover { generation, code_hash } => {
                let generation = generation.to_string();
                let consumed = sqlx::query(sqlx::AssertSqlSafe($db.sql(REMOVE_RECOVERY)))
                    .bind($owner)
                    .bind(&generation)
                    .bind(code_hash)
                    .execute(&mut *$tx)
                    .await?
                    .rows_affected();
                if consumed != 1 {
                    return Ok(Outcome::Rejected);
                }
                // 删除绑定级联清除其他恢复码，失败时本次消费也随事务回滚。
                sqlx::query(sqlx::AssertSqlSafe($db.sql(REMOVE_TOTP_BINDING)))
                    .bind($owner)
                    .bind(&generation)
                    .execute(&mut *$tx)
                    .await?
                    .rows_affected()
            }
        }
    }};
}

pub(super) use apply_totp;
