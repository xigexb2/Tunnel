//! 在已注册的 FRP 代理与已授权的访问会话之间协调 XTCP 直连

mod analysis;
mod trials;

use std::{
    collections::{HashMap, hash_map::Entry},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use tokio::{
    io::AsyncWriteExt,
    sync::oneshot,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use tunnel_frp::{
    FrpCodec, Message, NatHoleClient, NatHoleReport, NatHoleResp, NatHoleSid, NatHoleVisitor,
    NewProxy, verify_auth_key,
};
use uuid::Uuid;

use self::analysis::{Analyzer, PeerAddresses};
use super::{WRITE_TIMEOUT, session::FrpSession};

/// 全部已注册 XTCP 代理的上限
const MAX_PROXIES: usize = 1024;
/// 正在交换候选地址或等待报告的会合事务上限
const MAX_PENDING: usize = 128;
/// 客户端取得 SID 后提交探测结果的最长时间
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);
/// 上游先启动接收端，再启动发送端
const SENDER_DELAY: Duration = Duration::from_secs(1);
/// 探测超时后仍保留上游报告容许的额外时间
const REPORT_GRACE: Duration = Duration::from_secs(30);

/// FRP 监听器共享的 XTCP 注册与会合状态
#[derive(Default)]
pub(super) struct NatRendezvous(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    routes: HashMap<String, Arc<Route>>,
    pending: HashMap<String, Pending>,
}

struct Route {
    owner: Arc<FrpSession>,
    secret: String,
    allow_users: Vec<String>,
    stop: CancellationToken,
    analyzer: Mutex<Analyzer>,
}

struct Pending {
    route: Arc<Route>,
    proxy_name: String,
    client: Option<oneshot::Sender<NatHoleClient>>,
    report: Option<oneshot::Sender<NatHoleReport>>,
}

/// 活跃代理持有注册租约，取消或释放代理时撤销注册
pub(super) struct NatRouteLease {
    state: Arc<Mutex<State>>,
    name: String,
}

impl Drop for NatRouteLease {
    /// 回收当前代理的注册和相关会合工作
    fn drop(&mut self) {
        if let Some(route) = lock(&self.state).routes.remove(&self.name) {
            route.stop.cancel();
        }
    }
}

/// 会合工作结束后释放占用的待处理名额
struct PendingLease {
    state: Arc<Mutex<State>>,
    sid: String,
}

impl Drop for PendingLease {
    /// 回收与本次会合标识关联的消息通道
    fn drop(&mut self) {
        lock(&self.state).pending.remove(&self.sid);
    }
}

struct Rendezvous {
    lease: PendingLease,
    visitor: NatHoleVisitor,
    visitor_addresses: PeerAddresses,
    route: Arc<Route>,
    client: oneshot::Receiver<NatHoleClient>,
    report: oneshot::Receiver<NatHoleReport>,
}

impl NatRendezvous {
    /// 注册由当前控制会话提供的 XTCP 代理
    pub(super) fn register(
        &self,
        owner: &Arc<FrpSession>,
        proxy: NewProxy,
        stop: CancellationToken,
    ) -> Result<NatRouteLease> {
        let name = proxy.proxy_name;
        ensure!(!proxy.sk.is_empty(), "FRP XTCP 代理需要 secretKey");
        let mut state = lock(&self.0);
        ensure!(
            state.routes.len() < MAX_PROXIES,
            "FRP XTCP 代理数量已达上限"
        );
        let Entry::Vacant(entry) = state.routes.entry(name.clone()) else {
            bail!("FRP XTCP 代理名称已存在");
        };
        entry.insert(Arc::new(Route {
            owner: owner.clone(),
            secret: proxy.sk,
            allow_users: proxy.allow_users,
            stop,
            analyzer: Mutex::default(),
        }));
        Ok(NatRouteLease {
            state: self.0.clone(),
            name,
        })
    }

    /// 立即回复预检，或在授权后启动有界的独立会合任务
    pub(super) async fn visitor(
        &self,
        session: &Arc<FrpSession>,
        input: NatHoleVisitor,
    ) -> Result<()> {
        validate_transaction(&input.transaction_id)?;
        let route = self.authorize(session, &input);
        let response = match route {
            Ok(_) if input.pre_check => NatHoleResp {
                transaction_id: input.transaction_id,
                ..NatHoleResp::default()
            },
            Ok(route) => match self.open(input.clone(), route) {
                Ok(pending) => {
                    let session = session.clone();
                    tokio::spawn(pending.run(session));
                    return Ok(());
                }
                Err(error) => error_response(input.transaction_id, error.to_string()),
            },
            Err(error) => error_response(input.transaction_id, error.to_string()),
        };
        session.send(Message::NatHoleResp(response)).await
    }

    /// 仅接受注册代理所属控制会话的候选地址
    pub(super) fn client(&self, session: &Arc<FrpSession>, input: NatHoleClient) {
        if validate_transaction(&input.transaction_id).is_err() {
            return;
        }
        let mut state = lock(&self.0);
        if let Some(pending) = state.pending.get_mut(&input.sid)
            && Arc::ptr_eq(&pending.route.owner, session)
            && pending.proxy_name == input.proxy_name
            && let Some(sender) = pending.client.take()
        {
            let _ = sender.send(input);
        }
    }

    /// 仅接受原代理会话对此次探测发出的结果
    pub(super) fn report(&self, session: &Arc<FrpSession>, input: NatHoleReport) {
        let mut state = lock(&self.0);
        if let Some(pending) = state.pending.get_mut(&input.sid)
            && Arc::ptr_eq(&pending.route.owner, session)
            && pending.client.is_none()
            && let Some(sender) = pending.report.take()
        {
            let _ = sender.send(input);
        }
    }

    /// 对预检和实际会合都执行代理访问用户校验，并校验会合签名
    fn authorize(&self, session: &FrpSession, input: &NatHoleVisitor) -> Result<Arc<Route>> {
        let route = lock(&self.0)
            .routes
            .get(&input.proxy_name)
            .filter(|route| !route.stop.is_cancelled())
            .cloned()
            .context("FRP XTCP 代理未注册")?;
        let allowed = if route.allow_users.is_empty() {
            session.user() == route.owner.user()
        } else {
            route
                .allow_users
                .iter()
                .any(|user| user == "*" || user == session.user())
        };
        ensure!(allowed, "FRP XTCP 访问用户未获授权");
        ensure!(
            input.pre_check || verify_auth_key(&route.secret, input.timestamp, &input.sign_key),
            "FRP XTCP 会合签名校验失败"
        );
        Ok(route)
    }

    /// 在容量检查后建立一次性的代理响应通道和报告通道
    fn open(&self, visitor: NatHoleVisitor, route: Arc<Route>) -> Result<Rendezvous> {
        ensure!(
            matches!(visitor.protocol.as_str(), "kcp" | "quic"),
            "FRP XTCP 直连协议不受支持"
        );
        let visitor_addresses =
            PeerAddresses::parse(&visitor.mapped_addrs, &visitor.assisted_addrs)?;
        let mut state = lock(&self.0);
        ensure!(
            state.pending.len() < MAX_PENDING,
            "FRP XTCP 会合数量已达上限"
        );
        let (client_tx, client) = oneshot::channel();
        let (report_tx, report) = oneshot::channel();
        let sid = Uuid::new_v4().simple().to_string();
        let Entry::Vacant(entry) = state.pending.entry(sid.clone()) else {
            bail!("FRP XTCP 会合标识已存在");
        };
        entry.insert(Pending {
            route: route.clone(),
            proxy_name: visitor.proxy_name.clone(),
            client: Some(client_tx),
            report: Some(report_tx),
        });
        Ok(Rendezvous {
            lease: PendingLease {
                state: self.0.clone(),
                sid,
            },
            visitor,
            visitor_addresses,
            route,
            client,
            report,
        })
    }
}

impl Rendezvous {
    /// 会话或代理关闭时立即取消会合任务并回收通道
    async fn run(mut self, visitor: Arc<FrpSession>) {
        let proxy_stop = self.route.stop.clone();
        let owner = self.route.owner.clone();
        tokio::select! {
            biased;
            _ = proxy_stop.cancelled() => {},
            _ = owner.cancellation().cancelled() => {},
            _ = owner.identity.cancelled() => {},
            _ = visitor.cancellation().cancelled() => {},
            _ = visitor.identity.cancelled() => {},
            result = self.exchange(&visitor) => {
                if let Err(error) = result {
                    tracing::debug!(proxy = ?self.visitor.proxy_name, %error, "FRP XTCP 会合结束");
                    let response = error_response(self.visitor.transaction_id.clone(), error.to_string());
                    let _ = timeout(WRITE_TIMEOUT, visitor.send(Message::NatHoleResp(response))).await;
                }
            },
        }
    }

    /// 发放 SID，交换两端候选地址和互补探测策略，记录一次报告
    async fn exchange(&mut self, visitor_session: &FrpSession) -> Result<()> {
        let (work, protocol) = self
            .route
            .owner
            .start_work(&self.visitor.proxy_name, None, None)
            .await?;
        let mut work = FrpCodec::new(work, protocol);
        let sid = self.lease.sid.clone();
        let message = Message::NatHoleSid(NatHoleSid {
            sid: sid.clone(),
            ..NatHoleSid::default()
        });
        // 发送写侧 FIN，避免 yamux 卸载流时以 RST 丢弃对端未消费的数据
        timeout(WRITE_TIMEOUT, async {
            work.write_message(&message).await?;
            work.get_mut().shutdown().await?;
            Ok::<_, tunnel_frp::Error>(())
        })
        .await
        .context("写入 FRP XTCP 会合标识超时")??;
        drop(work);

        let client = timeout(EXCHANGE_TIMEOUT, &mut self.client)
            .await
            .context("等待 FRP XTCP 代理端超时")?
            .context("FRP XTCP 代理端已关闭")?;
        let client_addresses =
            match PeerAddresses::parse(&client.mapped_addrs, &client.assisted_addrs) {
                Ok(addresses) => addresses,
                Err(error) => {
                    let response = error_response(client.transaction_id, error.to_string());
                    let _ = timeout(
                        WRITE_TIMEOUT,
                        self.route.owner.send(Message::NatHoleResp(response)),
                    )
                    .await;
                    return Err(error);
                }
            };
        let (choice, visitor_response, client_response) = lock(&self.route.analyzer).responses(
            &self.visitor,
            &client,
            &self.visitor_addresses,
            &client_addresses,
        );
        let report_timeout =
            Duration::from_millis(u64::from(client_response.detect_behavior.read_timeout_ms))
                + REPORT_GRACE;
        let (visitor_result, client_result) = tokio::join!(
            send_response(visitor_session, visitor_response),
            send_response(&self.route.owner, client_response),
        );
        visitor_result?;
        client_result?;
        if let Ok(Ok(report)) = timeout(report_timeout, &mut self.report).await
            && report.success
        {
            lock(&self.route.analyzer).report_success(choice);
        }
        Ok(())
    }
}

/// 先通知接收方启动监听，再通知发送方开始上游探测
async fn send_response(session: &FrpSession, response: NatHoleResp) -> Result<()> {
    if response.detect_behavior.role == "sender" {
        sleep(SENDER_DELAY).await;
    }
    timeout(WRITE_TIMEOUT, session.send(Message::NatHoleResp(response)))
        .await
        .context("发送 FRP XTCP 会合响应超时")?
}

/// 校验事务标识以避免无边界的关联键
fn validate_transaction(transaction_id: &str) -> Result<()> {
    ensure!(
        !transaction_id.is_empty()
            && transaction_id.len() <= 128
            && !transaction_id.chars().any(char::is_control),
        "FRP XTCP 会合事务标识无效"
    );
    Ok(())
}

/// 生成上游能够关联到原始请求的错误响应
fn error_response(transaction_id: String, error: String) -> NatHoleResp {
    NatHoleResp {
        transaction_id,
        error,
        ..NatHoleResp::default()
    }
}

/// 从同步会合状态取得短期锁，调用方不能跨异步让出边界
fn lock<T>(state: &Mutex<T>) -> MutexGuard<'_, T> {
    state.lock().unwrap_or_else(|error| error.into_inner())
}
