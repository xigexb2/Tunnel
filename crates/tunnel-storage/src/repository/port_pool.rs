//! 原生仓储负责端口池数据的读取、分页及批量变更。

mod read;
pub use read::PortPoolFilter;
mod write;

use crate::{PortPoolEntry, PortScope};

pub(crate) struct PoolEntry {
    pub(crate) view: PortPoolEntry,
    scope: PortScope,
    assignee: String,
}

impl PoolEntry {
    pub(crate) fn allows(&self, owner: &str, provider: &str) -> bool {
        self.view.enabled
            && self.view.group_enabled
            && self.scope.allows(&self.assignee, owner, provider)
    }
}

pub(crate) struct PortAccess {
    pub(crate) permit: Option<(PortScope, String, bool)>,
    pub(crate) required: bool,
}

pub(crate) fn port_number(value: i64) -> sqlx::Result<u16> {
    u16::try_from(value).map_err(|_| sqlx::Error::Protocol("端口值超出范围".into()))
}

pub(crate) enum PoolChange<'a> {
    Add(&'a str),
    Update {
        group: Option<&'a str>,
        enabled: Option<bool>,
    },
    Delete,
}
