//! 持久化迁移双方身份与回执，遇到连接中断时保留安全的重试点

use super::LockedDatabase;
use crate::{
    Backend,
    upgrade::connection::{MigrationSession, RuntimeConnection},
};
use anyhow::{Context, Result, ensure};
use std::borrow::Cow;
use uuid::Uuid;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS database_cutover (
    slot BIGINT PRIMARY KEY CHECK(slot=1),
    database_id VARCHAR(36) NOT NULL,
    outgoing_target VARCHAR(36) NOT NULL DEFAULT '',
    outgoing_id VARCHAR(36) NOT NULL DEFAULT '',
    incoming_source VARCHAR(36) NOT NULL DEFAULT '',
    incoming_id VARCHAR(36) NOT NULL DEFAULT '',
    incoming_complete BIGINT NOT NULL DEFAULT 0 CHECK(incoming_complete IN (0,1))
);
"#;

pub(in crate::upgrade) const SELECT: &str = "SELECT database_id,outgoing_target,outgoing_id,incoming_source,incoming_id,\
                      incoming_complete FROM database_cutover WHERE slot=1";

pub(in crate::upgrade) struct State {
    database_id: String,
    outgoing_target: String,
    outgoing_id: String,
    incoming_source: String,
    incoming_id: String,
    pub(super) incoming_complete: bool,
}

pub(crate) async fn ensure_startable(connection: &mut impl RuntimeConnection) -> Result<()> {
    connection.verify_cutover().await
}

pub(in crate::upgrade) fn verify_startable(state: Option<State>) -> Result<()> {
    if let Some(state) = state {
        ensure!(
            state.outgoing_id.is_empty(),
            "数据库已冻结用于迁移 [{}]，请使用已确认的目标库或中止未提交迁移",
            state.outgoing_id
        );
        ensure!(
            state.incoming_id.is_empty() || state.incoming_complete,
            "目标数据库正在等待迁移 [{}] 完成",
            state.incoming_id
        );
    }
    Ok(())
}

pub(super) async fn load(connection: &mut MigrationSession<'_>, backend: Backend) -> Result<State> {
    if let Some(state) = read(connection).await? {
        return Ok(state);
    }
    let id = Uuid::new_v4().to_string();
    let statement = sql(
        backend,
        "INSERT INTO database_cutover(slot,database_id) VALUES(1,?)",
    );
    connection
        .execute(&statement, &[id.as_str().into()])
        .await?;
    read(connection).await?.context("缺少迁移数据库标识")
}

pub(super) async fn prepare(
    source: &mut LockedDatabase,
    from: &State,
    target: &mut LockedDatabase,
    to: &State,
) -> Result<String> {
    ensure!(
        from.incoming_id.is_empty() || from.incoming_complete,
        "源库仍在等待前一次迁移"
    );
    ensure!(
        from.outgoing_id.is_empty() || from.outgoing_target == to.database_id,
        "源库已冻结，必须使用原迁移目标"
    );
    ensure!(
        to.incoming_id.is_empty() || to.incoming_source == from.database_id,
        "目标库已保留给其他源库"
    );
    if to.incoming_complete {
        ensure!(to.incoming_id == from.outgoing_id, "目标库已有业务迁移回执");
        return Ok(to.incoming_id.clone());
    }
    ensure!(to.outgoing_id.is_empty(), "目标库已冻结为另一项迁移的源库");
    let id = if to.incoming_id.is_empty() {
        ensure!(from.outgoing_id.is_empty(), "目标库缺少对应的迁移准备记录");
        let id = Uuid::new_v4().to_string();
        let statement = sql(
            target.backend,
            "UPDATE database_cutover SET incoming_source=?,incoming_id=? WHERE slot=1",
        );
        target
            .connection
            .session()
            .execute(
                &statement,
                &[from.database_id.as_str().into(), id.as_str().into()],
            )
            .await
            .context("预留目标数据库失败")?;
        id
    } else {
        to.incoming_id.clone()
    };
    if from.outgoing_id.is_empty() {
        let statement = sql(
            source.backend,
            "UPDATE database_cutover SET outgoing_target=?,outgoing_id=? WHERE slot=1",
        );
        source
            .connection
            .session()
            .execute(
                &statement,
                &[to.database_id.as_str().into(), id.as_str().into()],
            )
            .await
            .context("持久化源数据库冻结状态失败")?;
    } else {
        ensure!(from.outgoing_id == id, "双方迁移编号不一致，请核对恢复点");
    }
    Ok(id)
}

pub(super) async fn finish(
    tx: &mut MigrationSession<'_>,
    backend: Backend,
    id: &str,
) -> Result<()> {
    let statement = sql(
        backend,
        "UPDATE database_cutover SET incoming_complete=1 WHERE slot=1 AND incoming_id=? AND incoming_complete=0",
    );
    let updated = tx.execute(&statement, &[id.into()]).await?;
    ensure!(updated == 1, "保存迁移回执失败");
    Ok(())
}

pub(super) async fn abort(
    source: &mut LockedDatabase,
    from: &State,
    target: &mut LockedDatabase,
    to: &State,
) -> Result<String> {
    ensure!(
        !to.incoming_id.is_empty() && to.incoming_source == from.database_id,
        "双方没有对应的待中止迁移"
    );
    ensure!(!to.incoming_complete, "目标库已提交，禁止解除源库冻结");
    if !from.outgoing_id.is_empty() {
        ensure!(
            from.outgoing_id == to.incoming_id && from.outgoing_target == to.database_id,
            "双方迁移身份不匹配"
        );
        source
            .connection
            .statement("UPDATE database_cutover SET outgoing_target='',outgoing_id='' WHERE slot=1")
            .await
            .context("解除源数据库冻结失败")?;
    }
    target
        .connection
        .statement("UPDATE database_cutover SET incoming_source='',incoming_id='' WHERE slot=1")
        .await
        .context("清除目标数据库预留失败")?;
    Ok(to.incoming_id.clone())
}

async fn read(connection: &mut MigrationSession<'_>) -> Result<Option<State>> {
    let Some(record) = connection.fetch_optional(SELECT, &[]).await? else {
        return Ok(None);
    };
    decode_state((
        record.required_text(0)?,
        record.required_text(1)?,
        record.required_text(2)?,
        record.required_text(3)?,
        record.required_text(4)?,
        record.required_number(5)?,
    ))
    .map(Some)
}

pub(in crate::upgrade) type StateRow = (String, String, String, String, String, i64);

pub(in crate::upgrade) fn decode_state(row: StateRow) -> Result<State> {
    let state = State {
        database_id: row.0,
        outgoing_target: row.1,
        outgoing_id: row.2,
        incoming_source: row.3,
        incoming_id: row.4,
        incoming_complete: row.5 == 1,
    };
    ensure!(
        Uuid::parse_str(&state.database_id).is_ok()
            && valid_pair(&state.outgoing_target, &state.outgoing_id)
            && valid_pair(&state.incoming_source, &state.incoming_id)
            && (!state.incoming_complete || !state.incoming_id.is_empty()),
        "数据库迁移记录不完整"
    );
    Ok(state)
}

fn valid_pair(identity: &str, id: &str) -> bool {
    (identity.is_empty() && id.is_empty())
        || (Uuid::parse_str(identity).is_ok() && Uuid::parse_str(id).is_ok())
}

fn sql(backend: Backend, statement: &'static str) -> Cow<'static, str> {
    if matches!(backend, Backend::Postgres) {
        return Cow::Owned(statement.replacen('?', "$1", 1).replacen('?', "$2", 1));
    }
    Cow::Borrowed(statement)
}
