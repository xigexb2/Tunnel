use std::{
    io::BufReader,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use rumqttc::{
    Transport,
    v5::{
        AsyncClient, Event, EventLoop, MqttOptions,
        mqttbytes::{
            QoS,
            v5::{Packet, PubAckReason, Publish, SubscribeReasonCode, UnsubAckReason},
        },
    },
};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::{sync::mpsc, time::timeout};

const MQTT_QUEUE: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PACKET: u32 = 20 * 1024;

#[derive(Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerConfig {
    pub host: String,
    pub port: u16,
    pub client_id: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub password_file: Option<PathBuf>,
    pub ca_pem: Option<PathBuf>,
    pub client_cert_pem: Option<PathBuf>,
    pub client_key_pem: Option<PathBuf>,
}

impl BrokerConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            ServerName::try_from(self.host.as_str()).is_ok() && self.port != 0,
            "MQTT Broker 主机名或端口无效"
        );
        ensure!(
            !self.client_id.is_empty()
                && self.client_id.len() <= 128
                && !self.client_id.contains('\0'),
            "MQTT Client ID 无效"
        );
        ensure!(
            self.password.is_none() || self.password_file.is_none(),
            "MQTT 密码和密码文件只能配置一项"
        );
        ensure!(
            self.username.is_some() == (self.password.is_some() || self.password_file.is_some()),
            "MQTT 用户名和密码必须同时配置"
        );
        ensure!(
            self.client_cert_pem.is_some() == self.client_key_pem.is_some(),
            "MQTT 客户端证书和私钥必须同时配置"
        );
        Ok(())
    }

    pub fn resolve_paths(&mut self, directory: &Path) {
        for path in [
            &mut self.password_file,
            &mut self.ca_pem,
            &mut self.client_cert_pem,
            &mut self.client_key_pem,
        ]
        .into_iter()
        .flatten()
        {
            if path.is_relative() {
                *path = directory.join(&*path);
            }
        }
    }

    async fn options(&self) -> Result<MqttOptions> {
        self.validate()?;
        let ca_bytes = match &self.ca_pem {
            Some(path) => Some(tokio::fs::read(path).await.context("读取 MQTT Broker CA")?),
            None => None,
        };
        let roots = load_roots(ca_bytes).await?;
        let builder =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots);
        let tls = match (&self.client_cert_pem, &self.client_key_pem) {
            (Some(cert), Some(key)) => {
                let cert = tokio::fs::read(cert)
                    .await
                    .context("读取 MQTT 客户端证书")?;
                let key = tokio::fs::read(key).await.context("读取 MQTT 客户端私钥")?;
                let chain = rustls_pemfile::certs(&mut BufReader::new(cert.as_slice()))
                    .collect::<std::io::Result<Vec<_>>>()?;
                let key = rustls_pemfile::private_key(&mut BufReader::new(key.as_slice()))?
                    .context("MQTT 客户端私钥文件中没有受支持的私钥")?;
                builder.with_client_auth_cert(chain, key)?
            }
            _ => builder.with_no_client_auth(),
        };
        let mut options = MqttOptions::new(&self.client_id, &self.host, self.port);
        options
            .set_clean_start(true)
            .set_session_expiry_interval(Some(0))
            .set_max_packet_size(Some(MAX_PACKET))
            .set_receive_maximum(Some(MQTT_QUEUE as u16))
            .set_outgoing_inflight_upper_limit(MQTT_QUEUE as u16)
            .set_request_problem_info(Some(0))
            .set_keep_alive(Duration::from_secs(15))
            .set_connection_timeout(IO_TIMEOUT.as_secs())
            .set_transport(Transport::tls_with_config(tls.into()));
        let password = match &self.password_file {
            Some(path) => {
                let password = tokio::fs::read_to_string(path)
                    .await
                    .context("读取 MQTT 密码文件")?;
                Some(password.trim_end_matches(['\r', '\n']).to_owned())
            }
            None => self.password.clone(),
        };
        if let (Some(username), Some(password)) = (&self.username, password) {
            options.set_credentials(username, password);
        }
        Ok(options)
    }
}

async fn load_roots(ca: Option<Vec<u8>>) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    if let Some(ca) = ca {
        for cert in rustls_pemfile::certs(&mut BufReader::new(ca.as_slice())) {
            roots.add(cert?)?;
        }
    } else {
        let native = tokio::task::spawn_blocking(rustls_native_certs::load_native_certs).await?;
        roots.add_parsable_certificates(native.certs);
    }
    ensure!(!roots.is_empty(), "没有可用于验证 MQTT Broker 的 CA");
    Ok(roots)
}

pub(crate) struct Routing {
    client: AsyncClient,
    confirmed: mpsc::Receiver<Ack>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ack {
    Subscribe,
    Unsubscribe,
}

pub(crate) async fn open(
    config: &BrokerConfig,
) -> Result<(
    Routing,
    AsyncClient,
    mpsc::Receiver<Publish>,
    impl Future<Output = Result<()>> + use<>,
)> {
    let options = config.options().await?;
    let (client, events) = AsyncClient::new(options, MQTT_QUEUE);
    let (payload_tx, payload_rx) = mpsc::channel(MQTT_QUEUE);
    let (confirmed_tx, confirmed) = mpsc::channel(1);
    let routing = Routing {
        client: client.clone(),
        confirmed,
    };
    Ok((
        routing,
        client,
        payload_rx,
        poll_events(events, payload_tx, confirmed_tx),
    ))
}

impl Routing {
    pub async fn subscribe(&mut self, topic: &str) -> Result<()> {
        timeout(IO_TIMEOUT, async {
            self.client.subscribe(topic, QoS::AtLeastOnce).await?;
            self.confirm(Ack::Subscribe).await
        })
        .await
        .context("等待 MQTT 订阅确认超时")?
    }

    pub async fn unsubscribe(&mut self, topic: &str) -> Result<()> {
        timeout(IO_TIMEOUT, async {
            self.client.unsubscribe(topic).await?;
            self.confirm(Ack::Unsubscribe).await
        })
        .await
        .context("等待 MQTT 取消订阅确认超时")?
    }

    async fn confirm(&mut self, want: Ack) -> Result<()> {
        ensure!(
            self.confirmed.recv().await == Some(want),
            "MQTT Broker 订阅操作未成功"
        );
        Ok(())
    }
}

async fn poll_events(
    mut events: EventLoop,
    payload: mpsc::Sender<Publish>,
    confirmed: mpsc::Sender<Ack>,
) -> Result<()> {
    loop {
        match events.poll().await.context("MQTT Broker 连接失败")? {
            Event::Incoming(Packet::Publish(packet)) if !packet.retain => {
                timeout(IO_TIMEOUT, payload.send(packet))
                    .await
                    .context("MQTT 接收队列持续满载")?
                    .context("MQTT 下游已关闭")?;
            }
            Event::Incoming(Packet::SubAck(ack)) => {
                ensure!(
                    ack.return_codes.as_slice() == [SubscribeReasonCode::Success(QoS::AtLeastOnce)],
                    "MQTT Broker 拒绝 QoS 1 订阅"
                );
                confirmed.try_send(Ack::Subscribe)?;
            }
            Event::Incoming(Packet::UnsubAck(ack)) => {
                ensure!(
                    ack.reasons.as_slice() == [UnsubAckReason::Success],
                    "MQTT Broker 拒绝取消订阅"
                );
                confirmed.try_send(Ack::Unsubscribe)?;
            }
            Event::Incoming(Packet::PubAck(ack)) => match ack.reason {
                PubAckReason::Success => {}
                // 当前主题的对端须先确认订阅，缺少订阅者时由上层重新握手。
                PubAckReason::NoMatchingSubscribers => bail!("MQTT 对端主题尚未订阅"),
                _ => bail!("MQTT Broker 拒绝发布"),
            },
            Event::Incoming(Packet::Disconnect(_)) => bail!("MQTT Broker 已断开"),
            _ => {}
        }
    }
}
