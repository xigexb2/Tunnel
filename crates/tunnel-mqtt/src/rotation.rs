//! 在端到端 TLS 内协调主题轮换，使旧主题在对端确认后退出

use std::time::Duration;

use anyhow::{Context, Result, ensure};
use tokio::{
    sync::{mpsc, oneshot},
    time::{Instant, sleep_until, timeout, timeout_at},
};
use uuid::Uuid;

use crate::{
    PeerTopics,
    raw::Transport,
    topics::{Role, Topics},
};

const PERIOD: Duration = Duration::from_secs(3600);
const PREPARE: Duration = Duration::from_secs(30);
const GRACE: Duration = Duration::from_secs(15);

/// 单次轮换的提议、订阅确认、切换提交和排空确认
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Control {
    Offer(Uuid),
    Ready(Uuid),
    Commit(Uuid),
    Drained(Uuid),
}

impl Control {
    pub const PAYLOAD_LEN: usize = 16;

    pub fn encode(self) -> (u8, Uuid) {
        match self {
            Self::Offer(id) => (1, id),
            Self::Ready(id) => (2, id),
            Self::Commit(id) => (3, id),
            Self::Drained(id) => (4, id),
        }
    }

    pub fn decode(kind: u8, data: &[u8]) -> Result<Self> {
        let id = Uuid::from_slice(data).context("MQTT 主题代次格式无效")?;
        let message = match kind {
            1 => Self::Offer(id),
            2 => Self::Ready(id),
            3 => Self::Commit(id),
            4 => Self::Drained(id),
            _ => anyhow::bail!("未知的 MQTT 会话控制消息"),
        };
        Ok(message)
    }
}

/// 首次轮换完成后发布就绪信号，后续轮换失败会结束整个会话
pub(crate) async fn run(
    transport: &mut Transport,
    peer: PeerTopics,
    role: Role,
    rx: mpsc::Receiver<Control>,
    tx: mpsc::Sender<Control>,
    started: oneshot::Sender<()>,
) -> Result<()> {
    let mut rotation = Rotation {
        current: peer.pair(role, None),
        transport,
        peer,
        role,
        rx,
        tx,
    };
    let mut expires = match role {
        Role::Server => rotation.rotate_server(None).await?,
        Role::Client => rotation.rotate_client(Instant::now() + PREPARE).await?,
    };
    started
        .send(())
        .map_err(|_| anyhow::anyhow!("MQTT 会话已取消"))?;

    loop {
        expires = match role {
            Role::Server => rotation.rotate_server(Some(expires)).await?,
            Role::Client => rotation.rotate_client(expires + GRACE).await?,
        };
    }
}

struct Rotation<'a> {
    transport: &'a mut Transport,
    peer: PeerTopics,
    role: Role,
    rx: mpsc::Receiver<Control>,
    tx: mpsc::Sender<Control>,
    current: Topics,
}

impl Rotation<'_> {
    // 服务端在周期到期前准备新主题，到期后才提交发送方向的切换
    async fn rotate_server(&mut self, deadline: Option<Instant>) -> Result<Instant> {
        let id = Uuid::new_v4();
        let next = self.peer.pair(self.role, Some(id));
        if let Some(at) = deadline {
            sleep_until(at - PREPARE).await;
        }
        let ready_by = deadline.unwrap_or_else(|| Instant::now() + PREPARE);
        timeout_at(ready_by, async {
            self.transport.subscribe_next(&next.incoming).await?;
            self.send(Control::Offer(id)).await?;
            self.expect(Control::Ready(id)).await
        })
        .await
        .context("MQTT 新主题准备超时")??;
        if let Some(at) = deadline {
            sleep_until(at).await;
        }
        let expires = self.switch(&next);
        timeout(GRACE, async {
            self.send(Control::Commit(id)).await?;
            self.expect(Control::Drained(id)).await
        })
        .await
        .context("MQTT 对端主题切换超时")??;
        self.retire(next).await?;
        Ok(expires)
    }

    // 提交前新旧接收主题并存，客户端仍向旧主题发送
    async fn rotate_client(&mut self, deadline: Instant) -> Result<Instant> {
        let next = timeout_at(deadline, async {
            let Some(Control::Offer(id)) = self.rx.recv().await else {
                anyhow::bail!("缺少 MQTT 新主题提议");
            };
            let next = self.peer.pair(self.role, Some(id));
            ensure!(
                next.incoming != self.current.incoming,
                "服务端重复使用 MQTT 主题代次"
            );
            self.transport.subscribe_next(&next.incoming).await?;
            self.send(Control::Ready(id)).await?;
            self.expect(Control::Commit(id)).await?;
            Ok::<_, anyhow::Error>((id, next))
        })
        .await
        .context("MQTT 新主题未及时启用")??;
        let (id, next) = next;
        let expires = self.switch(&next);
        self.send(Control::Drained(id)).await?;
        self.retire(next).await?;
        Ok(expires)
    }

    fn switch(&self, next: &Topics) -> Instant {
        self.transport.outgoing.send_replace(next.outgoing.clone());
        Instant::now() + PERIOD
    }

    async fn retire(&mut self, next: Topics) -> Result<()> {
        // 对端切换消息与同方向的数据共用有序字节流，读到该消息后旧主题已排空。
        self.transport
            .retire(&self.current.incoming, &next.incoming)
            .await?;
        self.current = next;
        Ok(())
    }

    async fn expect(&mut self, expected: Control) -> Result<()> {
        ensure!(
            self.rx.recv().await == Some(expected),
            "MQTT 轮换会话代次或阶段不匹配"
        );
        Ok(())
    }

    async fn send(&self, message: Control) -> Result<()> {
        timeout(GRACE, self.tx.send(message))
            .await
            .context("MQTT 轮换发送超时")?
            .map_err(|_| anyhow::anyhow!("MQTT 轮换发送端关闭"))
    }
}
