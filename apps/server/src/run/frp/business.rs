//! FRP HTTP、HTTPS、TCPMUX 与私有访问映射的注册和生命周期。

mod datagrams;
mod http;
mod listeners;
mod payload;
mod routes;
mod streams;
mod visitors;

use super::{
    BoxStream,
    rate::{RateLimit, wrap_work},
    session::FrpSession,
};
use crate::run::frp_ingress::FrpIngress;
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use hyper::{HeaderMap, header::HeaderValue};
use listeners::{ListenerLease, Listeners};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tunnel_frp::{NewProxy, WireProtocol};
use tunnel_storage::normalize_public_host;

pub(super) use datagrams::serve_udp;
pub(super) use payload::wrap_payload;

const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 512;
const MAX_ROUTES: usize = 4_096;
const MAX_PROXY_ROUTES: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Protocol {
    Http,
    Https,
    Connect,
    Private,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct RouteKey {
    protocol: Protocol,
    host: String,
    location: String,
    username: String,
}

struct RouteGroup {
    members: Vec<Arc<Route>>,
    next: usize,
}

struct Route {
    session: Arc<FrpSession>,
    proxy: NewProxy,
    rate: Option<RateLimit>,
    stopped: CancellationToken,
    request_headers: HeaderMap,
    response_headers: HeaderMap,
    rewrite_host: Option<HeaderValue>,
}

pub(super) struct Business {
    routes: Mutex<HashMap<RouteKey, RouteGroup>>,
    http: Option<SocketAddr>,
    https: Option<SocketAddr>,
    tcpmux: Option<SocketAddr>,
    subdomain_host: Option<String>,
    connect_passthrough: bool,
    slots: Arc<Semaphore>,
    ingress: Arc<FrpIngress>,
    listeners: Listeners,
}

pub(super) struct RouteLease {
    business: Arc<Business>,
    route: Arc<Route>,
    keys: Vec<RouteKey>,
    listener: Option<Arc<ListenerLease>>,
}

impl RouteLease {
    /// 共享端口被撤销或监听意外退出时，关联代理退出并释放名称租约。
    pub(super) async fn listener_closed(&self) {
        match &self.listener {
            Some(listener) => listener.closed().await,
            None => std::future::pending().await,
        }
    }
}

impl Drop for RouteLease {
    fn drop(&mut self) {
        self.route.stopped.cancel();
        let mut routes = self.business.routes();
        for key in &self.keys {
            if let Some(group) = routes.get_mut(key) {
                group
                    .members
                    .retain(|route| !Arc::ptr_eq(route, &self.route));
                if group.members.is_empty() {
                    routes.remove(key);
                }
            }
        }
    }
}

impl Business {
    pub(super) fn new(
        http: Option<SocketAddr>,
        https: Option<SocketAddr>,
        tcpmux: Option<SocketAddr>,
        subdomain_host: Option<String>,
        connect_passthrough: bool,
        ingress: Arc<FrpIngress>,
    ) -> Result<Arc<Self>> {
        ensure!(
            [http, https, tcpmux]
                .into_iter()
                .flatten()
                .all(|address| address.port() != 0),
            "FRP 域名代理入口需要明确的端口池端口"
        );
        Ok(Arc::new(Self {
            routes: Mutex::default(),
            http,
            https,
            tcpmux,
            subdomain_host: subdomain_host
                .as_deref()
                .map(normalize_public_host)
                .transpose()?,
            connect_passthrough,
            slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            ingress,
            listeners: Listeners::default(),
        }))
    }

    pub(super) async fn register(
        self: &Arc<Self>,
        session: Arc<FrpSession>,
        proxy: NewProxy,
    ) -> Result<(String, RouteLease)> {
        let (keys, remote, endpoint) = self.route_keys(&proxy)?;
        let route = Arc::new(Route {
            rate: RateLimit::from_proxy(&proxy),
            stopped: session.cancellation().child_token(),
            request_headers: headers(&proxy.headers)?,
            response_headers: headers(&proxy.response_headers)?,
            rewrite_host: (!proxy.host_header_rewrite.is_empty())
                .then(|| HeaderValue::from_str(&proxy.host_header_rewrite))
                .transpose()?,
            proxy,
            session,
        });
        let listener = match endpoint {
            Some((protocol, address)) => Some(
                self.listeners
                    .acquire(self, &route.session.identity, protocol, address)
                    .await?,
            ),
            None => None,
        };
        let mut routes = self.routes();
        ensure!(
            routes
                .values()
                .map(|group| group.members.len())
                .sum::<usize>()
                + keys.len()
                <= MAX_ROUTES,
            "FRP 业务域名路由数量已达上限"
        );
        for key in &keys {
            let Some(group) = routes.get(key) else {
                continue;
            };
            let existing = &group.members[0].proxy;
            let incoming = &route.proxy;
            ensure!(
                key.protocol != Protocol::Private
                    && !existing.group.is_empty()
                    && existing.group == incoming.group
                    && existing.group_key == incoming.group_key
                    && existing.http_user == incoming.http_user
                    && existing.http_pwd == incoming.http_pwd,
                "FRP 路由重复或代理组配置不一致"
            );
        }
        for key in &keys {
            routes
                .entry(key.clone())
                .or_insert_with(|| RouteGroup {
                    members: Vec::new(),
                    next: 0,
                })
                .members
                .push(route.clone());
        }
        Ok((
            remote,
            RouteLease {
                business: self.clone(),
                route,
                keys,
                listener,
            },
        ))
    }

    fn routes(&self) -> MutexGuard<'_, HashMap<RouteKey, RouteGroup>> {
        self.routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Route {
    async fn open(
        &self,
        src: Option<SocketAddr>,
        dst: Option<SocketAddr>,
    ) -> Result<(BoxStream, WireProtocol)> {
        let (stream, wire) = tokio::select! {
            biased;
            _ = self.stopped.cancelled() => anyhow::bail!("FRP 代理已关闭"),
            result = self.session.start_work(&self.proxy.proxy_name, src, dst) => result?,
        };
        let stream = wrap_work(
            stream,
            self.session.token().as_bytes(),
            &self.proxy,
            self.rate.as_ref(),
        )?;
        Ok((stream, wire))
    }

    fn check_auth(&self, credentials: Option<&Credentials>) -> bool {
        (self.proxy.http_user.is_empty() && self.proxy.http_pwd.is_empty())
            || credentials.is_some_and(|value| {
                value.user == self.proxy.http_user
                    && aws_lc_rs::constant_time::verify_slices_are_equal(
                        &value.password,
                        self.proxy.http_pwd.as_bytes(),
                    )
                    .is_ok()
            })
    }
}

struct Credentials {
    user: String,
    password: Vec<u8>,
}

fn credentials(header: &[u8]) -> Option<Credentials> {
    let (scheme, value) = std::str::from_utf8(header).ok()?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") || value.len() > 1024 {
        return None;
    }
    let mut decoded = STANDARD.decode(value.trim_start()).ok()?;
    let colon = decoded.iter().position(|byte| *byte == b':')?;
    let password = decoded.split_off(colon + 1);
    decoded.pop();
    let user = String::from_utf8(decoded).ok()?;
    Some(Credentials { user, password })
}

fn headers(values: &HashMap<String, String>) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    for (name, value) in values {
        let name = hyper::header::HeaderName::from_bytes(name.as_bytes())?;
        ensure!(
            !http::connection_header(&name) && name != hyper::header::CONTENT_LENGTH,
            "FRP 不能覆盖连接或消息分帧头"
        );
        headers.insert(name, HeaderValue::from_str(value)?);
    }
    Ok(headers)
}
