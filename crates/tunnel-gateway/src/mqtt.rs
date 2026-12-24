//! 服务端主动接入 MQTT Broker，并按客户端登记管理桥接会话。

use crate::{ServerHooks, Tls, connections};
use anyhow::{Result, ensure};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
    time::{Instant, sleep},
};
pub use tunnel_mqtt::{
    BrokerConfig as MqttBrokerConfig, BrokerSecurity as MqttBrokerSecurity,
    ClientTlsIdentity as MqttClientTlsIdentity, PeerTopics as MqttPeerTopics,
};
use tunnel_pki as pki;
use tunnel_protocol::control_auth::{
    DDNS_PROXY_V1_TLS_ALPN, DDNS_TLS_ALPN, EXTENSIONS_TLS_ALPN, PROXY_V1_TLS_ALPN,
    RESOURCES_TLS_ALPN,
};
use tunnel_session::{
    State,
    mqtt_runtime::{MqttPeerActivity, MqttPeerRegistration, MqttStage},
};

#[derive(Clone, PartialEq, Eq)]
pub struct MqttPeer {
    pub device_id: String,
    pub profile_id: String,
    pub broker: MqttBrokerConfig,
    pub topics: MqttPeerTopics,
}

struct Task {
    peer: MqttPeer,
    stop: watch::Sender<bool>,
    job: JoinHandle<()>,
    _registration: MqttPeerRegistration,
}

impl Drop for Task {
    fn drop(&mut self) {
        self.stop.send_replace(true);
        self.job.abort();
    }
}

pub async fn run_mqtt(
    mut registrations: watch::Receiver<Vec<MqttPeer>>,
    state: Arc<State>,
    tls: watch::Receiver<Tls>,
    hooks: ServerHooks,
) -> Result<()> {
    let mut tasks: HashMap<String, Task> = HashMap::new();
    loop {
        let current = registrations.borrow_and_update().clone();
        let mut incoming = HashMap::with_capacity(current.len());
        for peer in current {
            let id = peer.device_id.clone();
            peer.broker.validate()?;
            peer.topics.validate()?;
            ensure!(peer.topics.device == id, "MQTT 主题必须绑定对应的客户端");
            ensure!(incoming.insert(id, peer).is_none(), "MQTT 客户端重复登记");
        }
        let retired: Vec<_> = tasks
            .extract_if(|id, task| {
                task.job.is_finished() || incoming.get(id).is_none_or(|peer| task.peer != *peer)
            })
            .map(|(_, task)| task)
            .collect();
        stop_tasks(retired).await;
        // 回收旧会话期间可能已有新配置，避免按过期快照重新连接。
        match registrations.has_changed() {
            Ok(true) => continue,
            Ok(false) => {}
            Err(_) => break,
        }
        for (id, peer) in incoming {
            tasks.entry(id).or_insert_with(|| {
                let (stop, stopped) = watch::channel(false);
                let registration = state
                    .mqtt_runtime
                    .register(&peer.profile_id, &peer.device_id);
                let job = tokio::spawn(serve_peer(
                    peer.clone(),
                    state.clone(),
                    tls.clone(),
                    hooks.clone(),
                    stopped,
                    registration.activity(),
                ));
                Task {
                    peer,
                    stop,
                    job,
                    _registration: registration,
                }
            });
        }
        if registrations.changed().await.is_err() {
            break;
        }
    }
    stop_tasks(tasks.into_values().collect()).await;
    Ok(())
}

async fn stop_tasks(mut tasks: Vec<Task>) {
    for task in &tasks {
        task.stop.send_replace(true);
    }
    let _ = tokio::time::timeout(Duration::from_secs(8), async {
        for task in &mut tasks {
            let _ = (&mut task.job).await;
        }
    })
    .await;
}

async fn serve_peer(
    peer: MqttPeer,
    state: Arc<State>,
    mut tls: watch::Receiver<Tls>,
    hooks: ServerHooks,
    mut stop: watch::Receiver<bool>,
    activity: MqttPeerActivity,
) {
    let mut delay = Duration::from_secs(1);
    loop {
        if *stop.borrow_and_update() {
            break;
        }
        let configuration = tls.borrow_and_update().clone();
        activity.advance(MqttStage::BrokerConnection);
        let observed = activity.clone();
        let bridge = tokio::select! {
            _ = stop.changed() => break,
            changed = tls.changed() => {
                if changed.is_err() {
                    break;
                }
                continue;
            }
            result = tunnel_mqtt::accept_authorized_observed(
                &peer.broker,
                &peer.topics,
                configuration.mqtt,
                |certificate| connections::mqtt::authorize(
                    &state,
                    pki::fingerprint(certificate.as_ref()),
                    &peer.device_id,
                    &peer.profile_id,
                    configuration.expires_at,
                ),
                move |stage| observed.advance(match stage {
                    tunnel_mqtt::AcceptStage::BootstrapSubscription => MqttStage::BootstrapSubscription,
                    tunnel_mqtt::AcceptStage::WaitingForPeer => MqttStage::WaitingForPeer,
                    tunnel_mqtt::AcceptStage::DeviceTls => MqttStage::DeviceTls,
                    tunnel_mqtt::AcceptStage::DeviceAuthorization => MqttStage::DeviceAuthorization,
                    tunnel_mqtt::AcceptStage::SessionTopics => MqttStage::SessionTopics,
                }),
            ) => result,
        };
        let outcome = match bridge {
            Ok((bridge, authorized)) => {
                activity.advance(MqttStage::ControlHandshake);
                let started = Instant::now();
                let (cancel, request) = oneshot::channel();
                let target_headers = matches!(
                    bridge.alpn_protocol.as_deref(),
                    Some(
                        DDNS_PROXY_V1_TLS_ALPN
                            | DDNS_TLS_ALPN
                            | PROXY_V1_TLS_ALPN
                            | RESOURCES_TLS_ALPN
                            | EXTENSIONS_TLS_ALPN,
                    )
                );
                let ddns = matches!(
                    bridge.alpn_protocol.as_deref(),
                    Some(DDNS_PROXY_V1_TLS_ALPN | DDNS_TLS_ALPN)
                );
                let proxy_protocol_v1 = matches!(
                    bridge.alpn_protocol.as_deref(),
                    Some(DDNS_PROXY_V1_TLS_ALPN | PROXY_V1_TLS_ALPN)
                );
                let session = connections::mqtt::serve(
                    state.clone(),
                    Box::new(bridge.stream),
                    authorized,
                    hooks.clone(),
                    request,
                    target_headers,
                    ddns,
                    proxy_protocol_v1,
                    activity.clone(),
                );
                tokio::pin!(session);
                let outcome = tokio::select! {
                    _ = stop.changed() => {
                        let _ = cancel.send(());
                        let _ = session.await;
                        break;
                    }
                    result = &mut session => result,
                };
                if started.elapsed() >= Duration::from_secs(15) {
                    delay = Duration::from_secs(1);
                }
                outcome
            }
            Err(error) => Err(error),
        };
        if let Err(error) = outcome {
            tracing::debug!(%error, client_id = %peer.device_id, "MQTT 桥接会话已结束");
        }
        activity.retry();
        let spread = (delay / 4).as_millis() as u64 + 1;
        let jitter = (uuid::Uuid::new_v4().as_u128() as u64) % spread;
        tokio::select! {
            _ = stop.changed() => break,
            () = sleep(delay - Duration::from_millis(jitter)) => {}
        }
        delay = (delay * 2).min(Duration::from_secs(30));
    }
}
