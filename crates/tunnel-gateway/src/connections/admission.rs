//! 设备共端口在认证后按角色独立计数，释放协商槽位。

use super::super::{Role, device_key};
use anyhow::{Context, Result};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tunnel_protocol::{CONTROL, RELAY};

const CONNECTION_LIMIT: usize = 1024;

pub(crate) struct ConnectionLimits {
    handshakes: Arc<Semaphore>,
    shared: Option<Arc<SharedRoles>>,
    enrollment: Arc<device_key::Limits>,
}

struct SharedRoles {
    control: Arc<Semaphore>,
    relay: Arc<Semaphore>,
    visitor: Arc<Semaphore>,
}

pub(crate) struct ConnectionPermit {
    handshake: OwnedSemaphorePermit,
    shared: Option<Arc<SharedRoles>>,
    enrollment: Arc<device_key::Limits>,
}

impl ConnectionLimits {
    pub(crate) fn new(role: &Role) -> Self {
        Self {
            handshakes: Arc::new(Semaphore::new(CONNECTION_LIMIT)),
            enrollment: Arc::new(device_key::Limits::default()),
            shared: matches!(role, Role::SharedWeb(_)).then(|| {
                Arc::new(SharedRoles {
                    control: Arc::new(Semaphore::new(CONNECTION_LIMIT)),
                    relay: Arc::new(Semaphore::new(CONNECTION_LIMIT)),
                    visitor: Arc::new(Semaphore::new(CONNECTION_LIMIT)),
                })
            }),
        }
    }

    pub(crate) fn acquire(&self) -> Option<ConnectionPermit> {
        let handshake = self.handshakes.clone().try_acquire_owned().ok()?;
        Some(ConnectionPermit {
            handshake,
            shared: self.shared.clone(),
            enrollment: self.enrollment.clone(),
        })
    }
}

impl ConnectionPermit {
    pub(super) fn enrollment(&self) -> &device_key::Limits {
        &self.enrollment
    }

    pub(super) fn admit(self, path: &str) -> Result<OwnedSemaphorePermit> {
        let Some(roles) = self.shared else {
            return Ok(self.handshake);
        };
        let slots = match path {
            CONTROL => &roles.control,
            RELAY => &roles.relay,
            _ => &roles.visitor,
        };
        slots
            .clone()
            .try_acquire_owned()
            .context("当前设备入口角色连接已达上限")
    }
}
