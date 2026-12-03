//! 从客户端登记持续同步服务端 MQTT 会话。

use std::{future::pending, time::Duration};
use tokio::{
    sync::watch,
    time::{MissedTickBehavior, interval},
};
use tunnel_gateway::MqttPeer;
use tunnel_management::MqttDeploymentProfiles;
use tunnel_storage::Database;

pub(super) async fn watch(
    enabled: bool,
    profiles: &MqttDeploymentProfiles,
    database: &Database,
    updates: watch::Sender<Vec<MqttPeer>>,
) {
    if !enabled {
        return pending().await;
    }
    let mut poll = interval(Duration::from_secs(3));
    poll.set_missed_tick_behavior(MissedTickBehavior::Skip);
    poll.tick().await;
    loop {
        poll.tick().await;
        match profiles.peers(database).await {
            Ok(peers) => {
                updates.send_if_modified(|current| {
                    if *current == peers {
                        return false;
                    }
                    *current = peers;
                    true
                });
            }
            Err(error) => tracing::warn!(%error, "同步 MQTT 客户端登记失败"),
        }
    }
}
