//! 域名、请求路径和用户的 FRP 路由键及匹配优先级。

use super::{Business, MAX_PROXY_ROUTES, Protocol, Route, RouteKey};
use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, sync::Arc};
use tunnel_frp::NewProxy;
use tunnel_storage::normalize_public_host;

type RouteRegistration = (Vec<RouteKey>, String, Option<(Protocol, SocketAddr)>);

impl Business {
    pub(super) fn route_keys(&self, proxy: &NewProxy) -> Result<RouteRegistration> {
        let (protocol, listen) = match proxy.proxy_type.as_str() {
            "http" => (Protocol::Http, self.http),
            "https" => (Protocol::Https, self.https),
            "tcpmux" => {
                ensure!(
                    proxy.multiplexer == "httpconnect",
                    "FRP TCPMUX 需要 httpconnect"
                );
                (Protocol::Connect, self.tcpmux)
            }
            "stcp" | "sudp" => {
                ensure!(!proxy.sk.is_empty(), "FRP 私有代理需要密钥");
                return Ok((
                    vec![RouteKey {
                        protocol: Protocol::Private,
                        host: proxy.proxy_name.clone(),
                        location: String::new(),
                        username: String::new(),
                    }],
                    String::new(),
                    None,
                ));
            }
            _ => anyhow::bail!("不支持的 FRP 代理类型"),
        };
        let address = listen.context("对应的 FRP 业务入口未启用")?;
        let port = address.port();
        let mut domains = proxy
            .custom_domains
            .iter()
            .map(|domain| {
                let domain = normalize_route_host(domain)?;
                ensure!(
                    self.subdomain_host.as_deref().is_none_or(|suffix| {
                        domain
                            .strip_suffix(suffix)
                            .is_none_or(|prefix| !prefix.ends_with('.'))
                    }),
                    "FRP 自定义域名 {domain} 属于已配置的子域名后缀"
                );
                Ok(domain)
            })
            .collect::<Result<Vec<_>>>()?;
        if !proxy.subdomain.is_empty() {
            let suffix = self
                .subdomain_host
                .as_deref()
                .context("FRP 未配置子域名后缀")?;
            ensure!(!proxy.subdomain.contains('.'), "FRP 子域名必须为单个标签");
            domains.push(normalize_public_host(&format!(
                "{}.{suffix}",
                proxy.subdomain
            ))?);
        }
        domains.sort_unstable();
        domains.dedup();
        ensure!(!domains.is_empty(), "FRP 代理需要域名");
        let locations = if protocol == Protocol::Http && !proxy.locations.is_empty() {
            proxy
                .locations
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
        } else {
            vec![""]
        };
        ensure!(
            domains.len().saturating_mul(locations.len()) <= MAX_PROXY_ROUTES,
            "FRP 单个代理的域名路由数量已达上限"
        );
        let mut keys = Vec::new();
        let mut addresses = Vec::new();
        for host in domains {
            for location in &locations {
                ensure!(
                    location.is_empty() || location.starts_with('/'),
                    "FRP HTTP 路径前缀无效"
                );
                let key = RouteKey {
                    protocol,
                    host: host.clone(),
                    location: (*location).to_owned(),
                    username: if protocol == Protocol::Https {
                        String::new()
                    } else {
                        proxy.route_by_http_user.clone()
                    },
                };
                if !keys.contains(&key) {
                    keys.push(key);
                    addresses.push(if matches!(port, 80 | 443) {
                        host.clone()
                    } else {
                        format!("{host}:{port}")
                    });
                }
            }
        }
        Ok((keys, addresses.join(","), Some((protocol, address))))
    }

    pub(super) fn resolve(
        &self,
        protocol: Protocol,
        host: &str,
        path: &str,
        username: &str,
    ) -> Option<Arc<Route>> {
        let mut routes = self.routes();
        let best = routes
            .iter_mut()
            .filter_map(|(key, group)| {
                if key.protocol != protocol
                    || !path.starts_with(&key.location)
                    || (!key.username.is_empty() && key.username != username)
                {
                    return None;
                }
                let host_score = if host == key.host {
                    usize::MAX
                } else if protocol == Protocol::Private {
                    return None;
                } else if key.host == "*" {
                    0
                } else {
                    let suffix = key.host.strip_prefix('*')?;
                    host.strip_suffix(suffix).filter(|left| !left.is_empty())?;
                    suffix.len()
                };
                Some((
                    (host_score, !key.username.is_empty(), key.location.len()),
                    group,
                ))
            })
            .max_by_key(|(score, _)| *score);
        let (_, group) = best?;
        for _ in 0..group.members.len() {
            let route = &group.members[group.next % group.members.len()];
            group.next = group.next.wrapping_add(1);
            if route.active() {
                return Some(route.clone());
            }
        }
        None
    }
}

fn normalize_route_host(host: &str) -> Result<String> {
    if host == "*" {
        return Ok(host.to_owned());
    }
    if let Some(suffix) = host.strip_prefix("*.") {
        let suffix = normalize_public_host(suffix)?;
        ensure!(suffix.contains('.'), "FRP 通配域名需要至少两级后缀");
        return Ok(format!("*.{suffix}"));
    }
    normalize_public_host(host)
}
