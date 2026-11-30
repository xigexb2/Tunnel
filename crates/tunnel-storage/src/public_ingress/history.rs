//! 公网入口用稳定路由标识关联已保存的版本和网关结果。

use super::PublicRoute;
use crate::{
    Database,
    configuration_history::{ConfigurationEvent, Operation, Phase, ResourceKind},
};
use anyhow::Result;
use sqlx::{Any, Transaction};
use uuid::Uuid;

pub struct PublicRouteChange {
    pub route: PublicRoute,
    pub operation_id: String,
    pub revision: i64,
    action: &'static str,
}

impl PublicRouteChange {
    pub(super) fn new(route: PublicRoute, action: &'static str, revision: i64) -> Self {
        Self {
            route,
            operation_id: Uuid::new_v4().to_string(),
            revision,
            action,
        }
    }

    pub fn operation(&self) -> Operation<'_> {
        Operation {
            id: &self.operation_id,
            owner: &self.route.owner,
            kind: ResourceKind::PublicRoute,
            resource: &self.route.id,
            device: "",
            action: self.action,
            revision: self.revision,
        }
    }
}

impl Database {
    pub(super) async fn persist_public_route(
        &self,
        tx: &mut Transaction<'_, Any>,
        change: &PublicRouteChange,
    ) -> Result<()> {
        self.append_configuration_event(tx, &change.operation(), Phase::Persisted, "", "saved")
            .await
    }

    pub async fn pending_public_routes(&self) -> Result<Vec<ConfigurationEvent>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT e.* FROM configuration_events e WHERE e.kind='public_route' AND e.phase='persisted' \
             AND NOT EXISTS (SELECT 1 FROM configuration_events finished WHERE finished.operation_id=e.operation_id \
             AND finished.owner=e.owner AND finished.phase IN ('platform_applied','failed','superseded')) \
             ORDER BY e.happened_at,e.operation_id LIMIT 128",
        )).fetch_all(self.read_pool()).await?)
    }
}
