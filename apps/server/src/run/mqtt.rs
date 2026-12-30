//! 从客户端登记持续同步服务端 MQTT 会话。

use std::time::Duration;
use tokio::{
    sync::watch,
    time::{MissedTickBehavior, interval},
};
use tunnel_gateway::MqttPeer;
use tunnel_management::MqttDeploymentProfiles;
use tunnel_storage::Database;

/// 把数据库中的当前 MQTT 配置与运行态会话同步，随网关代次结束
pub(super) async fn watch(
    profiles: &MqttDeploymentProfiles,
    database: &Database,
    updates: watch::Sender<Vec<MqttPeer>>,
) {
    let mut poll = interval(Duration::from_secs(3));
    poll.set_missed_tick_behavior(MissedTickBehavior::Skip);
    poll.tick().await;
    let withdraw = || {
        // Broker 配置失效时先撤下旧会话，数据库查询可中断或尚未恢复。
        if updates.send_if_modified(|current| profiles.retain_current_peers(current)) {
            tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", "已撤销配置失效的 MQTT 会话");
        }
    };
    loop {
        tokio::select! {
            _ = poll.tick() => {}
            _ = profiles.changed() => withdraw(),
        }
        let synced = loop {
            tokio::select! {
                biased;
                _ = profiles.changed() => withdraw(),
                result = profiles.peers(database) => break result,
            }
        };
        match synced {
            Ok(mut peers) => {
                profiles.retain_current_peers(&mut peers);
                let count = peers.len();
                if updates.send_if_modified(|current| {
                    if *current == peers {
                        return false;
                    }
                    *current = peers;
                    true
                }) {
                    tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", count, "已同步 MQTT 客户端登记");
                }
            }
            Err(error) => tracing::warn!(%error, "同步 MQTT 客户端登记失败"),
        }
    }
}
