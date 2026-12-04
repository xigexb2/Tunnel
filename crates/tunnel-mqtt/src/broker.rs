use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use rumqttc::{
    AsyncClient, Broker, Event, EventLoop, MqttOptions, Packet, PubAckReason, Publish, QoS,
    SubscribeReasonCode, Transport, UnsubAckReason,
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use tokio::{fs, io::AsyncReadExt, sync::mpsc, time::timeout};
use zeroize::Zeroizing;

#[path = "broker/client_tls.rs"]
mod client_tls;
pub use client_tls::ClientTlsIdentity;

const MQTT_QUEUE: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PACKET: u32 = 20 * 1024;
const MAX_PEM: u64 = 128 * 1024;
const MAX_PASSWORD: usize = 1024;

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
    #[serde(skip)]
    pub password_inline: Option<Arc<Zeroizing<String>>>,
    #[serde(skip)]
    pub ca_inline: Option<Arc<[u8]>>,
    #[serde(skip)]
    pub client_tls_inline: Option<Arc<ClientTlsIdentity>>,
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
        let password_sources = [
            self.password.is_some(),
            self.password_file.is_some(),
            self.password_inline.is_some(),
        ]
        .into_iter()
        .filter(|configured| *configured)
        .count();
        ensure!(password_sources <= 1, "MQTT 密码只能配置一项");
        ensure!(
            self.username.is_some() == (password_sources == 1),
            "MQTT 用户名和密码必须同时配置"
        );
        ensure!(
            self.username.as_deref().is_none_or(|username| {
                !username.is_empty()
                    && username.len() <= 256
                    && !username.chars().any(char::is_control)
            }),
            "MQTT 用户名无效"
        );
        if let Some(password) = &self.password {
            validate_password(password)?;
        }
        if let Some(password) = &self.password_inline {
            validate_password(password)?;
        }
        ensure!(
            self.ca_inline
                .as_ref()
                .is_none_or(|ca| self.ca_pem.is_none()
                    && !ca.is_empty()
                    && ca.len() as u64 <= MAX_PEM),
            "MQTT CA 材料无效"
        );
        ensure!(
            self.client_cert_pem.is_some() == self.client_key_pem.is_some()
                && !(self.client_cert_pem.is_some() && self.client_tls_inline.is_some()),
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
        let ca_file = match &self.ca_pem {
            Some(path) => Some(
                read_material(path, MAX_PEM)
                    .await
                    .context("读取 MQTT Broker CA")?,
            ),
            None => None,
        };
        let ca_bytes = self
            .ca_inline
            .as_deref()
            .or_else(|| ca_file.as_ref().map(|bytes| bytes.as_slice()));
        let roots = load_roots(ca_bytes).await?;
        let builder =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots);
        let tls = match (
            &self.client_cert_pem,
            &self.client_key_pem,
            &self.client_tls_inline,
        ) {
            (Some(cert), Some(key), None) => {
                let cert = read_material(cert, MAX_PEM)
                    .await
                    .context("读取 MQTT 客户端证书")?;
                let key = read_material(key, MAX_PEM)
                    .await
                    .context("读取 MQTT 客户端私钥")?;
                let (chain, key) = client_tls::parse(&cert, &key)?;
                builder.with_client_auth_cert(chain, key)?
            }
            (None, None, Some(identity)) => {
                let (chain, key) =
                    client_tls::parse(identity.certificate(), identity.private_key())?;
                builder.with_client_auth_cert(chain, key)?
            }
            _ => builder.with_no_client_auth(),
        };
        let mut options = MqttOptions::new(&self.client_id, Broker::tcp(&self.host, self.port));
        let mut network = options.network_options();
        network.set_tcp_nodelay(true);
        options
            .set_network_options(network)
            .set_clean_start(true)
            .set_session_expiry_interval(Some(0))
            .set_max_packet_size(Some(MAX_PACKET))
            .set_receive_maximum(Some(MQTT_QUEUE as u16))
            .set_outgoing_inflight_upper_limit(MQTT_QUEUE as u16)
            .set_request_problem_info(Some(0))
            .set_keep_alive(15)
            .set_connect_timeout(IO_TIMEOUT)
            .set_transport(Transport::tls_with_config(tls.into()));
        if let Some(username) = &self.username {
            if let Some(path) = &self.password_file {
                let bytes = read_material(path, MAX_PASSWORD as u64 + 2)
                    .await
                    .context("读取 MQTT 密码文件")?;
                let password = std::str::from_utf8(&bytes).context("MQTT 密码必须为 UTF-8")?;
                let password = password
                    .strip_suffix("\r\n")
                    .or_else(|| password.strip_suffix('\n'))
                    .unwrap_or(password);
                validate_password(password)?;
                let length = password.len();
                options.set_credentials(username, Bytes::from_owner(bytes).slice(..length));
            } else if let Some(password) = self.password.as_deref().or_else(|| {
                self.password_inline
                    .as_ref()
                    .map(|password| password.as_str())
            }) {
                options.set_credentials(
                    username,
                    Bytes::from_owner(Zeroizing::new(password.as_bytes().to_vec())),
                );
            }
        }
        Ok(options)
    }
}

fn validate_password(password: &str) -> Result<()> {
    ensure!(
        !password.is_empty()
            && password.len() <= MAX_PASSWORD
            && !password.chars().any(char::is_control),
        "MQTT 密码长度无效或包含控制字符"
    );
    Ok(())
}

async fn read_material(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        fs::metadata(path).await?.is_file(),
        "MQTT 材料必须是普通文件"
    );
    let file = fs::File::open(path).await?;
    let metadata = file.metadata().await?;
    ensure!(
        metadata.is_file() && metadata.len() <= limit,
        "MQTT 材料类型或大小无效"
    );
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(limit + 1).read_to_end(&mut bytes).await?;
    ensure!(
        !bytes.is_empty() && bytes.len() as u64 <= limit,
        "MQTT 材料为空或超过大小上限"
    );
    Ok(bytes)
}

async fn load_roots(ca: Option<&[u8]>) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    if let Some(ca) = ca {
        for cert in CertificateDer::pem_slice_iter(ca) {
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
    let (client, events) = AsyncClient::builder(options)
        .capacity(MQTT_QUEUE)
        .try_build()?;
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
