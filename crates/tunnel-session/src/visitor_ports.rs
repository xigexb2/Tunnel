//! 客户端监听的确认只接受当前已认证控制会话的回执。

use crate::State;
use std::{net::SocketAddr, time::Duration};
use tokio::{sync::oneshot, time::timeout};
use tunnel_protocol::{
    Kind,
    managed_visitors::{ListenerReservation, ListenerStatus},
};
use uuid::Uuid;

pub struct VisitorPortExchange {
    pub reservation: ListenerReservation,
    pub reply: oneshot::Sender<ListenerStatus>,
}

#[derive(Debug)]
pub enum VisitorPortError {
    Offline,
    Unsupported,
    Unconfirmed,
    Occupied,
    Unavailable,
}

impl State {
    /// 请求访问端绑定实际入口，供随后下发的同路径配置接管。
    pub async fn reserve_visitor_listener(
        &self,
        device: &str,
        path: &str,
        listen: SocketAddr,
        kind: Kind,
    ) -> Result<(), VisitorPortError> {
        let (generation, sender) = {
            let controls = self.controls.lock().await;
            let control = controls
                .get(device)
                .filter(|control| !control.commands.is_closed())
                .ok_or(VisitorPortError::Offline)?;
            let sender = control
                .visitor_ports
                .clone()
                .ok_or(VisitorPortError::Unsupported)?;
            (control.generation, sender)
        };
        let (reply, incoming) = oneshot::channel();
        let reservation = ListenerReservation {
            id: Uuid::new_v4(),
            path: path.to_owned(),
            listen,
            kind,
        };
        let status = timeout(Duration::from_secs(6), async {
            sender
                .send(VisitorPortExchange { reservation, reply })
                .await
                .ok()?;
            incoming.await.ok()
        })
        .await
        .ok()
        .flatten()
        .ok_or(VisitorPortError::Unconfirmed)?;
        if !self.verify_snapshot_generation(device, generation).await {
            return Err(VisitorPortError::Unconfirmed);
        }
        match status {
            ListenerStatus::Reserved => Ok(()),
            ListenerStatus::Occupied => Err(VisitorPortError::Occupied),
            ListenerStatus::Unavailable => Err(VisitorPortError::Unavailable),
        }
    }
}
