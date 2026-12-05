//! 运行权丢失后独立检查数据库是否仍可服务。

use super::{CHECK_TIMEOUT, GatewayDatabaseGuard, MaintenanceConnection, RuntimeConnection, time};

impl GatewayDatabaseGuard {
    /// 通过限时只读查询检查数据库可达性，探测不会重新取得网关运行权。
    pub async fn database_reachable(&self) -> bool {
        let probe = async {
            let mut connection = MaintenanceConnection::connect(&self.url, self.backend).await?;
            connection.statement("SELECT 1").await?;
            anyhow::Ok(())
        };
        matches!(time::timeout(CHECK_TIMEOUT, probe).await, Ok(Ok(())))
    }
}
