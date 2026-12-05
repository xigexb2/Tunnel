//! 为 GeoX 提供独立的数据库命名空间及分块事务写入

use crate::Database;
use std::sync::Arc;
use tunnel_geox::{Store, StoreChanges, StoreFuture};

const NAMESPACE: &str = "geox";

struct Adapter(Arc<Database>);

impl Database {
    /// 返回持有共享数据库句柄的 GeoX 适配器，用于读写完整的数据代次
    pub fn geox_store(self: &Arc<Self>) -> impl Store + use<> {
        Adapter(Arc::clone(self))
    }
}

impl Store for Adapter {
    fn get<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Option<Vec<u8>>> {
        Box::pin(self.0.runtime_value(NAMESPACE, key))
    }

    fn apply<'a>(&'a self, changes: StoreChanges<'a>) -> StoreFuture<'a, ()> {
        Box::pin(self.0.apply_runtime_values(NAMESPACE, changes))
    }
}
