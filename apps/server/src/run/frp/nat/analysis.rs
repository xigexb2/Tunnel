//! 根据 FRP v0.72.0 探测规则为授权会合选择两端的行为

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use tokio::time::Instant;
use tunnel_frp::{NatHoleClient, NatHoleDetectBehavior, NatHoleResp, NatHoleVisitor, PortsRange};

use super::trials::{self, Behavior, Role, Trial};

/// 每个代理保留的最大候选地址历史条目数
const MAX_HISTORIES: usize = 64;
/// 单端最多接受的映射地址与辅助地址数
const MAX_ADDRESSES: usize = 64;
/// 过期条目在后续会合推荐时清理
const RETENTION: Duration = Duration::from_secs(24 * 60 * 60);

/// 反映端口映射随目的地址变化的情况
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Mapping {
    Constant,
    Ip,
    Port,
    Both,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct PeerClass {
    first_ip: IpAddr,
    mapping: Mapping,
    regular: bool,
    public: bool,
}

/// 一端提交的 UDP 地址及其映射分类
#[derive(Clone)]
pub(super) struct PeerAddresses {
    mapped: Vec<SocketAddr>,
    assisted: Vec<SocketAddr>,
    class: PeerClass,
    port_span: u16,
}

impl PeerAddresses {
    /// 当映射地址少于两条或候选无法解析时拒绝会合
    pub(super) fn parse(mapped: &[String], assisted: &[String]) -> Result<Self> {
        ensure!(
            (2..=MAX_ADDRESSES).contains(&mapped.len()),
            "FRP XTCP 映射地址数量无效"
        );
        ensure!(
            assisted.len() <= MAX_ADDRESSES,
            "FRP XTCP 辅助地址数量已达上限"
        );
        let mapped = parse_addrs(mapped)?;
        let assisted = parse_addrs(assisted)?;
        let first = mapped[0];
        let (mut min_port, mut max_port) = (first.port(), first.port());
        let mut ip_changed = false;
        let mut port_changed = false;
        let mut public = false;
        for address in &mapped {
            ip_changed |= address.ip() != first.ip();
            port_changed |= address.port() != first.port();
            public |= assisted.iter().any(|local| local.ip() == address.ip());
            min_port = min_port.min(address.port());
            max_port = max_port.max(address.port());
        }
        let mapping = match (ip_changed, port_changed) {
            (false, false) => Mapping::Constant,
            (true, false) => Mapping::Ip,
            (false, true) => Mapping::Port,
            (true, true) => Mapping::Both,
        };
        let port_span = if mapping == Mapping::Port {
            max_port - min_port
        } else {
            0
        };
        let class = PeerClass {
            first_ip: first.ip(),
            mapping,
            regular: (1..=5).contains(&port_span),
            public,
        };
        Ok(Self {
            mapped,
            assisted,
            class,
            port_span,
        })
    }

    /// 将建议端口区间限制在对方最后一个映射端口的附近
    fn range(&self, max_span: u16) -> Vec<PortsRange> {
        if max_span == 0 {
            return Vec::new();
        }
        let port = self.mapped.last().expect("映射地址至少两条").port();
        let span = self.port_span.saturating_add(5).min(max_span);
        vec![PortsRange {
            from: port.saturating_sub(span).max(1),
            to: port.saturating_add(span),
        }]
    }
}

/// 校验可用于 UDP 会合的单播地址，允许测试和同机使用回环地址
fn parse_addrs(addresses: &[String]) -> Result<Vec<SocketAddr>> {
    addresses
        .iter()
        .map(|address| {
            let address: SocketAddr = address.parse().context("FRP XTCP 候选地址无效")?;
            let ip = address.ip();
            ensure!(
                address.port() != 0
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast()),
                "FRP XTCP 候选地址必须是非零端口的单播地址"
            );
            Ok(address)
        })
        .collect()
}

/// 一个代理的有界探测历史，随注册释放
#[derive(Default)]
pub(super) struct Analyzer(HashMap<[PeerClass; 2], History>);

struct History {
    candidates: Vec<(Trial, i16)>,
    touched: Instant,
}

/// 关联一条成功报告与当时选择的探测行为
pub(super) struct Choice {
    pair: [PeerClass; 2],
    index: usize,
}

impl Analyzer {
    /// 构造两个互补的推荐响应，并记录下次回退顺序
    pub(super) fn responses(
        &mut self,
        visitor: &NatHoleVisitor,
        client: &NatHoleClient,
        visitor_addrs: &PeerAddresses,
        client_addrs: &PeerAddresses,
    ) -> (Choice, NatHoleResp, NatHoleResp) {
        let pair = [client_addrs.class, visitor_addrs.class];
        let now = Instant::now();
        self.0
            .retain(|_, value| now.duration_since(value.touched) < RETENTION);
        if !self.0.contains_key(&pair)
            && self.0.len() >= MAX_HISTORIES
            && let Some(oldest) = self
                .0
                .iter()
                .min_by_key(|(_, value)| value.touched)
                .map(|(key, _)| *key)
        {
            self.0.remove(&oldest);
        }
        let history = self.0.entry(pair).or_insert_with(|| History {
            candidates: trial_candidates(pair),
            touched: now,
        });
        history.touched = now;
        let (index, (trial, score)) = history
            .candidates
            .iter_mut()
            .enumerate()
            .rev()
            .max_by_key(|(_, (_, score))| *score)
            .expect("每组地址分类至少有一种上游探测行为");
        *score = score.saturating_sub(1);
        let [client_behavior, visitor_behavior] = trial.behaviors;
        let timeout = client_behavior
            .send_delay_ms
            .max(visitor_behavior.send_delay_ms)
            + 5000
            + if client_behavior.listen_random != 0 || visitor_behavior.listen_random != 0 {
                30000
            } else {
                0
            };
        let visitor_response = response(
            &visitor.transaction_id,
            &visitor.protocol,
            &client.sid,
            trial.mode,
            visitor_behavior,
            timeout,
            client_addrs,
        );
        let client_response = response(
            &client.transaction_id,
            &visitor.protocol,
            &client.sid,
            trial.mode,
            client_behavior,
            timeout,
            visitor_addrs,
        );
        (Choice { pair, index }, visitor_response, client_response)
    }

    /// 成功报告提高该对端组合下对应探测行为的优先级
    pub(super) fn report_success(&mut self, choice: Choice) {
        if let Some(history) = self.0.get_mut(&choice.pair)
            && let Some((_, score)) = history.candidates.get_mut(choice.index)
        {
            history.touched = Instant::now();
            *score = (*score + 2).min(10);
        }
    }
}

/// 按上游顺序展开适用于当前映射的模式，再调整对端角色
fn trial_candidates(pair: [PeerClass; 2]) -> Vec<(Trial, i16)> {
    let [client, visitor] = pair;
    let easy = pair
        .iter()
        .filter(|peer| peer.mapping == Mapping::Constant)
        .count();
    let regular = pair.iter().filter(|peer| peer.regular).count();
    let modes: &[u8] = match (easy, regular) {
        (2, _) => &[0],
        (1, 1) => &[1, 2, 0],
        (1, _) => &[2, 1, 0],
        (0, 2) => &[3, 4],
        (0, 1) => &[4],
        _ => &[0, 1, 3],
    };
    let public_receiver = if client.public {
        Some(0)
    } else if visitor.public {
        Some(1)
    } else {
        None
    };
    let mut candidates = Vec::new();
    for &mode in modes {
        for mut trial in trials::for_mode(mode) {
            let score = if mode == 0 && easy > 0 {
                i16::from(
                    public_receiver
                        .is_some_and(|index| trial.behaviors[index].role == Role::Receiver),
                )
            } else {
                i16::from(easy == 0 && regular == 0)
            };
            if (mode == 1 && client.mapping == Mapping::Constant)
                || (mode == 2 && client.mapping != Mapping::Constant)
                || (mode == 4 && !client.regular)
            {
                trial.behaviors.swap(0, 1);
            }
            candidates.push((trial, score));
        }
    }
    candidates
}

/// 填写对方地址及本端建议，合并上游同一连续地址的重复出现
fn response(
    transaction_id: &str,
    protocol: &str,
    sid: &str,
    mode: u8,
    behavior: Behavior,
    timeout: u32,
    peer: &PeerAddresses,
) -> NatHoleResp {
    NatHoleResp {
        transaction_id: transaction_id.to_owned(),
        protocol: protocol.to_owned(),
        sid: sid.to_owned(),
        candidate_addrs: compact(&peer.mapped),
        assisted_addrs: compact(&peer.assisted),
        detect_behavior: NatHoleDetectBehavior {
            mode,
            role: behavior.role.as_str().to_owned(),
            ttl: behavior.ttl,
            send_delay_ms: behavior.send_delay_ms,
            read_timeout_ms: timeout - behavior.send_delay_ms,
            candidate_ports: peer.range(behavior.port_range),
            send_random_ports: behavior.send_random,
            listen_random_ports: behavior.listen_random,
        },
        error: String::new(),
    }
}

/// 把 SocketAddr 规范化为 FRP 使用的主机加端口字符串
fn compact(addrs: &[SocketAddr]) -> Vec<String> {
    let mut addrs: Vec<String> = addrs.iter().map(SocketAddr::to_string).collect();
    addrs.dedup();
    addrs
}
