//! 连接外部 Broker，限制消息队列大小并串行确认主题订阅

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
use rustls::{ClientConfig, pki_types::ServerName};
use tokio::{fs, io::AsyncReadExt, sync::mpsc, time::timeout};
use tunnel_pki::{pqc_provider, pqc_roots};
use zeroize::Zeroizing;

#[path = "broker/client_tls.rs"]
mod client_tls;
pub use client_tls::ClientTlsIdentity;

pub(crate) const MQTT_QUEUE: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PACKET: u32 = 20 * 1024;
const MAX_PEM: u64 = 128 * 1024;
const MAX_PASSWORD: usize = 1024;

/// 外部 Broker 的连接端点、账户和 TLS 材料来源
#[derive(Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerConfig {
    /// 用于 TCP 连接和 TLS 服务端名称验证的主机名或 IP
    pub host: String,
    /// Broker 的 TLS 监听端口，零值无效
    pub port: u16,
    /// Broker 使用的 MQTT Client ID，同一 Broker 上的并发连接需要不同标识
    pub client_id: String,
    /// 可选的用户名，配置后必须同时提供一种密码来源
    pub username: Option<String>,
    /// 由配置直接提供的密码，与密码文件和运行时注入互斥
    pub password: Option<String>,
    /// UTF-8 密码文件，读取时移除一个末尾换行
    pub password_file: Option<PathBuf>,
    /// 用于核验 Broker 证书的 ML-DSA-65 信任根文件
    pub ca_pem: Option<PathBuf>,
    /// 可选的双向 TLS 客户端证书链文件，须与私钥文件成对设置
    pub client_cert_pem: Option<PathBuf>,
    /// 与客户端叶证书配对的 PEM 私钥文件
    pub client_key_pem: Option<PathBuf>,
    /// 运行时注入的密码，最后一个持有者释放后清零
    #[serde(skip)]
    pub password_inline: Option<Arc<Zeroizing<String>>>,
    /// 运行时注入的信任根 PEM，与 CA 文件互斥
    #[serde(skip)]
    pub ca_inline: Option<Arc<[u8]>>,
    /// 运行时注入的客户端身份，与证书私钥文件互斥
    #[serde(skip)]
    pub client_tls_inline: Option<Arc<ClientTlsIdentity>>,
}

impl BrokerConfig {
    /// 检查参数及材料来源是否一致，连接时再读取和校验文件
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

    /// 将相对材料路径定位到配置目录，绝对路径保持原值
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
            .or_else(|| ca_file.as_ref().map(|bytes| bytes.as_slice()))
            .context("MQTT Broker 须配置一份 ML-DSA-65 CA 材料")?;
        let ca = std::str::from_utf8(ca_bytes).context("MQTT Broker CA 须为 UTF-8 PEM")?;
        let builder = ClientConfig::builder_with_provider(pqc_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(pqc_roots(ca).context("校验 MQTT Broker CA")?);
        let mut tls = match (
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
        tls.resumption = rustls::client::Resumption::disabled();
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

/// 通过独占可变借用保证同一连接同时只有一个订阅操作等待确认
pub(crate) struct Routing {
    client: AsyncClient,
    confirmed: mpsc::Receiver<Ack>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ack {
    Subscribe,
    Unsubscribe,
}

/// 返回订阅句柄、发布句柄、入站队列与需持续驱动的 MQTT 事件循环
pub(crate) async fn open<F>(
    config: &BrokerConfig,
    connected: F,
) -> Result<(
    Routing,
    AsyncClient,
    mpsc::Receiver<Publish>,
    impl Future<Output = Result<()>> + use<F>,
)>
where
    F: FnOnce() + Send + 'static,
{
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
        poll_events(events, payload_tx, confirmed_tx, Some(connected)),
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

// QoS 1 发布确认来自 Broker，接收端的业务字节顺序在传输层恢复
async fn poll_events(
    mut events: EventLoop,
    payload: mpsc::Sender<Publish>,
    confirmed: mpsc::Sender<Ack>,
    mut connected: Option<impl FnOnce() + Send + 'static>,
) -> Result<()> {
    loop {
        match events.poll().await.context("MQTT Broker 连接失败")? {
            Event::Incoming(Packet::ConnAck(_)) => {
                if let Some(connected) = connected.take() {
                    connected();
                }
            }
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
