//! 原生端口预留及附加提供端的授权检查。

use super::{Endpoint, Listener, NativeIngress, PortChange, PortError, Reserved};
use std::{net::SocketAddr, sync::Arc};
use tokio::net::{TcpListener, UdpSocket};
use tunnel_protocol::Kind;
use tunnel_session::State;
use tunnel_storage::{Mapping, NativeBackend, validate_native_backends};

const LISTENER_LIMIT: usize = 512;

impl NativeIngress {
    pub async fn prepare_managed(
        &self,
        state: &State,
        owner: &str,
        row: &Mapping,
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
        self.prepare_managed_backends(state, owner, row, backends)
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
        validate_native_backends(row, &backends).map_err(PortError::Storage)?;
        let mut change = PortChange {
            reserved: None,
            access: None,
            backends,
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
            change.reserved = self.prepare(owner, row, &change.backends).await?;
        }
        Ok(change)
    }

    async fn prepare(
        &self,
        owner: &str,
        row: &Mapping,
        backends: &[NativeBackend],
    ) -> Result<Option<Reserved>, PortError> {
        let Some(port) = row.port else {
            return Ok(None);
        };
        let config = self.config.as_ref().ok_or(PortError::Disabled)?;
        if !config.allows_port(port) {
            return Err(PortError::OutsideRange);
        }
        let key = Endpoint {
            addr: SocketAddr::new(config.ip, port),
            kind: if row.kind == "tcp" {
                Kind::Tcp
            } else {
                Kind::Udp
            },
        };
        let listeners = self.listeners.lock().await;
        let route_key = (owner.to_owned(), row.path.clone());
        let previous = listeners
            .get(&route_key)
            .filter(|entry| !entry.task.is_finished());
        if config.max_ports_per_provider > 0 {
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
                        route.mapping.provider == provider
                            || route
                                .backends
                                .extra()
                                .iter()
                                .any(|item| item.provider == provider)
                    })
                    .count();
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
                >= LISTENER_LIMIT
        {
            return Err(PortError::Limit);
        }
        drop(listeners);
        let listener = match key.kind {
            Kind::Tcp => TcpListener::bind(key.addr).await.map(Listener::Tcp),
            Kind::Udp => UdpSocket::bind(key.addr).await.map(Listener::Udp),
        }
        .map_err(PortError::Bind)?;
        Ok(Some(Reserved { key, listener }))
    }
}
