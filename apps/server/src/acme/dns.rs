//! ACME DNS-01 的纯 Rust 记录接口和传播检查。

use anyhow::{Result, bail, ensure};
use std::{
    future::Future,
    pin::Pin,
    sync::atomic::{AtomicU16, Ordering},
    time::{Duration, Instant},
};
use tokio::time::sleep;

#[path = "dns/dns_resolver.rs"]
mod dns_resolver;

const POLL_INTERVAL: Duration = Duration::from_secs(5);
const PROXY_DOH_FALLBACKS: [&str; 2] = [
    "https://dns.alidns.com/dns-query",
    "https://cloudflare-dns.com/dns-query",
];
static QUERY_ID: AtomicU16 = AtomicU16::new(1);

pub(crate) fn next_query_id() -> u16 {
    QUERY_ID.fetch_add(1, Ordering::Relaxed)
}

/// 已写入的 TXT 记录，清理时只删除本次签发创建的值。
#[derive(Clone, Debug)]
pub(crate) struct TxtLease {
    pub name: String,
    #[allow(dead_code)]
    pub value: String,
    pub record_id: Option<String>,
    /// 只有本次签发创建的记录允许自动删除，复用已有同值记录时保持不动。
    pub owned: bool,
}

pub(crate) type DnsFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// DNS 服务商适配器。实现必须保证删除操作不会影响其他订单的 TXT 值。
pub(crate) trait DnsProvider: Send + Sync {
    fn upsert_txt<'a>(&'a self, name: &'a str, value: &'a str, ttl: u32)
    -> DnsFuture<'a, TxtLease>;
    fn remove_txt<'a>(&'a self, lease: &'a TxtLease) -> DnsFuture<'a, ()>;
}

/// 一次订单创建的 TXT 记录集合。只保存服务商返回的 lease，避免清理时
/// 根据名称误删其他订单仍在使用的同名记录。
#[derive(Default)]
pub(crate) struct TxtLeaseSet {
    leases: Vec<TxtLease>,
}

impl TxtLeaseSet {
    pub(crate) fn push(&mut self, lease: TxtLease) {
        self.leases.push(lease);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.leases.is_empty()
    }

    /// 逆序释放记录。即使某条记录清理失败，也会继续尝试其他记录，最后
    /// 返回第一条错误，便于诊断而不留下更多临时记录。
    pub(crate) async fn cleanup(&mut self, provider: &dyn DnsProvider) -> Result<()> {
        let mut first_error = None;
        // 删除请求中途取消时，尚未确认的记录仍归清理守卫管理。
        while let Some(lease) = self.leases.last() {
            if lease.owned {
                tracing::info!(target: "tunnel_console::server", runtime_event = "acme.step", domain = %lease.name, "正在清理 DNS 验证 TXT 记录");
                if let Err(error) = provider.remove_txt(lease).await {
                    tracing::warn!(target: "tunnel_console::server", runtime_event = "acme.step", domain = %lease.name, code = "dns_cleanup", "清理 DNS 验证记录失败，请核对服务商记录");
                    first_error.get_or_insert(error);
                } else {
                    tracing::warn!(target: "tunnel_console::server", runtime_event = "acme.step", domain = %lease.name, "DNS 验证记录清理成功");
                }
            } else {
                tracing::info!(target: "tunnel_console::server", runtime_event = "acme.step", domain = %lease.name, "保留本次验证复用的已有 TXT 记录");
            }
            self.leases.pop();
        }
        if let Some(error) = first_error {
            Err(error)
        } else {
            Ok(())
        }
    }
}

/// 对 DNS API 的瞬时网络错误执行有限退避。调用者应在闭包内重新构造
/// 请求，避免复用已经消费的 RequestBuilder。attempts 表示总尝试次数。
pub(crate) async fn retry_with_backoff<T, Operation, OperationFuture>(
    domain: &str,
    mut operation: Operation,
    attempts: u8,
    initial_delay: Duration,
    max_delay: Duration,
) -> Result<T>
where
    Operation: FnMut() -> OperationFuture,
    OperationFuture: Future<Output = Result<T>>,
{
    let total = attempts.max(1);
    let mut delay = initial_delay.max(Duration::from_millis(100));
    let mut last_error = None;
    for index in 0..total {
        match operation().await {
            Ok(value) => return Ok(value),
            Err(error) => {
                tracing::warn!(target: "tunnel_console::server",
                    runtime_event = "acme.step",
                    domain,
                    attempt = index + 1,
                    total,
                    code = "dns_present",
                    "写入 DNS 验证记录失败"
                );
                last_error = Some(error);
                if index + 1 < total {
                    sleep(delay).await;
                    delay = delay.saturating_mul(2).min(max_delay.max(delay));
                }
            }
        }
    }
    Err(last_error.expect("至少执行一次 DNS API 请求"))
}

/// 等待 TXT 值在指定解析器中可见。解析失败会继续轮询，直到超时。
pub(crate) async fn wait_for_txt(
    name: &str,
    value: &str,
    resolvers: &[String],
    wait_seconds: Option<u32>,
    timeout_seconds: Option<u32>,
    proxy: Option<&tunnel_management::AcmeProxy>,
) -> Result<()> {
    let initial = Duration::from_secs(u64::from(wait_seconds.unwrap_or(1)));
    let limit = Duration::from_secs(u64::from(timeout_seconds.unwrap_or(120)));
    let deadline = Instant::now() + limit;
    sleep(initial.min(limit)).await;
    let mut endpoints = dns_resolver::resolver_endpoints(resolvers)?;
    if proxy.is_some() {
        // HTTP 代理只能承载 DoH，不能把 UDP、TCP 或 DoT 伪装成代理流量。
        let doh_endpoints: Vec<_> = endpoints
            .into_iter()
            .filter(|endpoint| matches!(endpoint, dns_resolver::ResolverEndpoint::Https { .. }))
            .collect();
        endpoints = if doh_endpoints.is_empty() {
            // 223.5.5.5 对应阿里 DNS，这里使用它的 DoH 域名以便安全复用 HTTP 代理。
            dns_resolver::resolver_endpoints(
                &PROXY_DOH_FALLBACKS
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<Vec<_>>(),
            )?
        } else {
            doh_endpoints
        };
    }
    let mut report_at = Instant::now() + Duration::from_secs(20);
    loop {
        let mut failed = 0;
        for endpoint in &endpoints {
            match dns_resolver::query_txt(endpoint, name, value, proxy).await {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(_) => failed += 1,
            }
        }
        let now = Instant::now();
        if now >= deadline {
            tracing::warn!(target: "tunnel_console::server", runtime_event = "acme.step", domain = %name, code = "dns_propagation", "等待 DNS 验证记录传播超时");
            bail!("DNS TXT 记录传播超时");
        }
        if now >= report_at {
            if failed == endpoints.len() {
                tracing::warn!(target: "tunnel_console::server", runtime_event = "acme.step", domain = %name, "本轮 DNS 解析器查询全部失败，将继续尝试");
            } else {
                tracing::info!(target: "tunnel_console::server", runtime_event = "acme.step", domain = %name, "DNS 验证记录尚未传播，将继续检查");
            }
            report_at = now + Duration::from_secs(20);
        }
        sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(now))).await;
    }
}

fn build_query(id: u16, name: &str) -> Result<Vec<u8>> {
    let name = name.trim_end_matches('.');
    ensure!(!name.is_empty() && name.len() <= 253, "DNS 名称无效");
    let mut packet = Vec::with_capacity(512);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100_u16.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        ensure!((1..=63).contains(&label.len()), "DNS 名称标签无效");
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&16_u16.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    Ok(packet)
}

fn parse_txt_response(packet: &[u8], id: u16, expected: &str) -> Result<bool> {
    ensure!(packet.len() >= 12, "DNS 响应过短");
    ensure!(
        u16::from_be_bytes([packet[0], packet[1]]) == id,
        "DNS 响应编号不匹配"
    );
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    ensure!(flags & 0x8000 != 0, "DNS 响应格式无效");
    if flags & 0x000f != 0 {
        return Ok(false);
    }
    let questions = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let answers = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut offset = 12;
    for _ in 0..questions {
        skip_name(packet, &mut offset)?;
        ensure!(offset + 4 <= packet.len(), "DNS 问题段截断");
        offset += 4;
    }
    for _ in 0..answers {
        skip_name(packet, &mut offset)?;
        ensure!(offset + 10 <= packet.len(), "DNS 记录头截断");
        let record_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let data_len = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        ensure!(offset + data_len <= packet.len(), "DNS 记录数据截断");
        if record_type == 16 && txt_matches(&packet[offset..offset + data_len], expected)? {
            return Ok(true);
        }
        offset += data_len;
    }
    Ok(false)
}

fn txt_matches(data: &[u8], expected: &str) -> Result<bool> {
    let mut offset = 0;
    let mut combined = Vec::new();
    while offset < data.len() {
        let length = data[offset] as usize;
        offset += 1;
        ensure!(offset + length <= data.len(), "DNS TXT 数据截断");
        combined.extend_from_slice(&data[offset..offset + length]);
        offset += length;
    }
    Ok(std::str::from_utf8(&combined).is_ok_and(|value| value == expected))
}

fn skip_name(packet: &[u8], offset: &mut usize) -> Result<()> {
    let mut jumps = 0;
    loop {
        ensure!(*offset < packet.len(), "DNS 名称截断");
        let length = packet[*offset];
        if length & 0xc0 == 0xc0 {
            ensure!(*offset + 2 <= packet.len(), "DNS 压缩指针截断");
            *offset += 2;
            return Ok(());
        }
        ensure!(length & 0xc0 == 0, "DNS 名称标签无效");
        *offset += 1;
        if length == 0 {
            return Ok(());
        }
        ensure!(
            (1..=63).contains(&(length as usize)) && *offset + length as usize <= packet.len(),
            "DNS 名称标签截断"
        );
        *offset += length as usize;
        jumps += 1;
        ensure!(jumps <= 127, "DNS 名称跳转过多");
    }
}
