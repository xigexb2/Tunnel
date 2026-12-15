//! 原生端口预留及附加提供端的授权检查。

use super::{Endpoint, Listener, NativeIngress, PortChange, PortError, Reserved};
use crate::CompatPortError;
use std::{
    collections::{HashMap, HashSet},
    io,
    net::SocketAddr,
    sync::Arc,
};
use tunnel_protocol::Kind;
use tunnel_session::State;
use tunnel_storage::{Mapping, NativeBackend, SERVER_PROVIDER, validate_native_backends};

const LISTENER_LIMIT: usize = 512;

impl NativeIngress {
    /// 返回当前由原生或兼容映射持有的端口及其协议。
    pub async fn listening_ports(&self) -> HashMap<u16, (bool, bool)> {
        let listeners = self.listeners.lock().await;
        let mut ports = self.compat_port_occupation();
        for entry in listeners.values().filter(|entry| !entry.task.is_finished()) {
            let flags = ports.entry(entry.key.addr.port()).or_default();
            match entry.key.kind {
                Kind::Tcp => flags.0 = true,
                Kind::Udp => flags.1 = true,
            }
        }
        ports
    }

    /// 保存停用映射时也使用实际监听方式校验端口，预留随调用结束释放。
    pub async fn reserve_inactive_port(
        &self,
        owner: &str,
        row: &Mapping,
    ) -> Result<PortChange, PortError> {
        Ok(PortChange {
            reserved: self.prepare(owner, row, &[], None).await?,
            access: None,
            backends: Vec::new(),
            health_check: None,
        })
    }

    /// 计算整批发布后的监听数量，避免逐条预留穿过容量限制。
    pub async fn validate_mapping_batch(
        &self,
        owner: &str,
        rows: &[(&Mapping, Vec<NativeBackend>)],
    ) -> Result<(), PortError> {
        if rows.is_empty() {
            return Ok(());
        }
        let compat = self.compat_ports.counts();
        let mut total = compat.total;
        let mut counts = compat.providers;
        let mut count = |row: &Mapping, backends: &[NativeBackend]| {
            total += 1;
            let providers: HashSet<_> = std::iter::once(&row.provider)
                .chain(backends.iter().map(|backend| &backend.provider))
                .filter(|provider| provider.as_str() != SERVER_PROVIDER)
                .collect();
            for provider in providers {
                *counts.entry(provider.clone()).or_insert(0_usize) += 1;
            }
        };
        let listeners = self.listeners.lock().await;
        for ((account, path), entry) in listeners.iter() {
            if entry.task.is_finished()
                || (account == owner && rows.iter().any(|(row, _)| &row.path == path))
            {
                continue;
            }
            let route = entry.route.borrow();
            count(&route.mapping, route.backends.extra());
        }
        for (row, backends) in rows.iter().filter(|(row, _)| row.enabled) {
            count(row, backends);
        }
        if total > LISTENER_LIMIT {
            return Err(PortError::Limit);
        }
        let limit = self
            .config
            .as_ref()
            .map_or(0, |config| config.max_ports_per_provider);
        if limit != 0 && counts.values().any(|&count| count > limit) {
            return Err(PortError::ProviderLimit);
        }
        Ok(())
    }

    /// 调用方持有映射写锁，兼容服务统一计入一个独立配额并共享总量上限。
    pub(super) async fn check_compat_capacity(
        &self,
        provider: Option<&str>,
    ) -> Result<(), CompatPortError> {
        let compat = self.compat_ports.counts();
        let mut total = compat.total;
        let mut subject_total = provider.map_or(compat.service, |id| {
            compat.providers.get(id).copied().unwrap_or_default()
        });
        let listeners = self.listeners.lock().await;
        for entry in listeners.values().filter(|entry| !entry.task.is_finished()) {
            total += 1;
            if let Some(id) = provider {
                subject_total += usize::from(has_provider(&entry.route.borrow(), id));
            }
        }
        if total >= LISTENER_LIMIT {
            return Err(CompatPortError::Limit);
        }
        let limit = self
            .config()
            .map_or(0, |config| config.max_ports_per_provider);
        if limit != 0 && subject_total >= limit {
            return Err(if provider.is_some() {
                CompatPortError::ProviderLimit
            } else {
                CompatPortError::ServiceLimit
            });
        }
        Ok(())
    }

    pub async fn prepare_managed(
        &self,
        state: &State,
        owner: &str,
        row: &Mapping,
    ) -> Result<PortChange, PortError> {
        self.recheck_managed(state, owner, row, None).await
    }

    /// 复验当前授权和容量，同时保留同一次配置操作已预留的套接字。
    pub async fn recheck_managed(
        &self,
        state: &State,
        owner: &str,
        row: &Mapping,
        previous: Option<PortChange>,
    ) -> Result<PortChange, PortError> {
        let backends = if row.port.is_some() {
            state
                .db
                .native_route_backends(owner, &row.path)
                .await
                .map_err(PortError::Storage)?
        } else {
            Vec::new()
        };
        self.prepare_with_reservation(
            state,
            owner,
            row,
            backends,
            previous.and_then(|change| change.reserved),
        )
        .await
    }

    /// 调用方持有映射写锁。只预留套接字，持久化后才发布生效。
    pub async fn prepare_managed_backends(
        &self,
        state: &State,
        owner: &str,
        row: &Mapping,
        backends: Vec<NativeBackend>,
    ) -> Result<PortChange, PortError> {
        self.prepare_with_reservation(state, owner, row, backends, None)
            .await
    }

    async fn prepare_with_reservation(
        &self,
        state: &State,
        owner: &str,
        row: &Mapping,
        backends: Vec<NativeBackend>,
        reservation: Option<Reserved>,
    ) -> Result<PortChange, PortError> {
        validate_native_backends(row, &backends).map_err(PortError::Storage)?;
        let mut change = PortChange {
            reserved: None,
            access: None,
            backends,
            health_check: None,
        };
        if row.port.is_some() && row.enabled {
            if !state
                .db
                .native_port_permitted_for(owner, row, &change.backends)
                .await
                .map_err(PortError::Storage)?
            {
                return Err(PortError::PoolDenied);
            }
            change.access = state
                .db
                .route_access(owner, &row.path)
                .await
                .map_err(PortError::Storage)?
                .map(Arc::new);
            if row.supports_native_health() {
                change.health_check = state
                    .db
                    .native_route_health(owner, &row.path)
                    .await
                    .map_err(PortError::Storage)?;
            }
            change.reserved = self
                .prepare(owner, row, &change.backends, reservation)
                .await?;
        }
        Ok(change)
    }

    async fn prepare(
        &self,
        owner: &str,
        row: &Mapping,
        backends: &[NativeBackend],
        reservation: Option<Reserved>,
    ) -> Result<Option<Reserved>, PortError> {
        let Some(port) = row.port else {
            return Ok(None);
        };
        let config = self.config.as_ref().ok_or(PortError::Disabled)?;
        if !self.allows_port(port) {
            return Err(PortError::OutsideRange);
        }
        if row.kind == "udp"
            && row.proxy_protocol.is_some()
            && config.ip.is_unspecified()
            && !super::udp::PacketSocket::WILDCARD_DESTINATION
        {
            return Err(PortError::ProxyDestination);
        }
        let key = Endpoint {
            addr: SocketAddr::new(config.ip, port),
            kind: if row.kind == "tcp" {
                Kind::Tcp
            } else {
                Kind::Udp
            },
        };
        if self.compat_port_occupied(port, key.kind) {
            return Err(PortError::Bind(io::Error::from(io::ErrorKind::AddrInUse)));
        }
        let compat = self.compat_ports.counts();
        let listeners = self.listeners.lock().await;
        let route_key = (owner.to_owned(), row.path.clone());
        let previous = listeners
            .get(&route_key)
            .filter(|entry| !entry.task.is_finished());
        // 直连只占用端口池和监听总量，不跨账号合并成同一台虚拟设备。
        if config.max_ports_per_provider > 0 && row.provider != SERVER_PROVIDER {
            let providers = std::iter::once(row.provider.as_str())
                .chain(backends.iter().map(|entry| entry.provider.as_str()));
            for provider in providers {
                let other_ports = listeners
                    .iter()
                    .filter(|(id, entry)| {
                        if *id == &route_key || entry.task.is_finished() {
                            return false;
                        }
                        let route = entry.route.borrow();
                        has_provider(&route, provider)
                    })
                    .count()
                    + compat.providers.get(provider).copied().unwrap_or_default();
                if other_ports >= config.max_ports_per_provider {
                    return Err(PortError::ProviderLimit);
                }
            }
        }
        if previous.is_some_and(|entry| entry.key == key) {
            return Ok(None);
        }
        if previous.is_none()
            && listeners
                .values()
                .filter(|entry| !entry.task.is_finished())
                .count()
                + compat.total
                >= LISTENER_LIMIT
        {
            return Err(PortError::Limit);
        }
        drop(listeners);
        if let Some(reservation) = reservation
            && reservation.key == key
        {
            return Ok(Some(reservation));
        }
        let listener = match key.kind {
            Kind::Tcp => tunnel_transport::bind_tcp_listener(key.addr).map(Listener::Tcp),
            Kind::Udp => super::udp::PacketSocket::bind(key.addr).map(Listener::Udp),
        }
        .map_err(PortError::Bind)?;
        Ok(Some(Reserved { key, listener }))
    }
}

/// 判断主目标或附加目标是否计入提供端配额。
fn has_provider(route: &super::Route, provider: &str) -> bool {
    route.mapping.provider == provider
        || route
            .backends
            .extra()
            .iter()
            .any(|item| item.provider == provider)
}
