//! 将同一控制监听上的入站连接移交给各协议本代次的鉴权入口。
//!
//! author: xigexb
//! data: 2026-12-12T13:38:25+08:00
//! since: 0.0.2

use super::classify::{self, Protocol};
use crate::run::{frp::FrpListener, neutrino::NeutrinoListener};
use anyhow::Result;
use std::{future::pending, sync::Arc};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinSet,
};
use tunnel_gateway::TcpIncoming;

/// 独立于各协议的长连接上限，只限制尚未识别协议的连接数。
const MAX_CLASSIFIERS: usize = 256;

#[derive(Clone)]
pub(in crate::run) struct ControlRoutes {
    frp: Option<mpsc::Sender<TcpStream>>,
    neutrino: Option<mpsc::Sender<(TcpStream, bool)>>,
    neutrino_tls: bool,
}

impl ControlRoutes {
    pub(in crate::run) fn new(
        frp: Option<&FrpListener>,
        neutrino: Option<&NeutrinoListener>,
    ) -> Self {
        Self {
            frp: frp.and_then(FrpListener::shared),
            neutrino: neutrino.and_then(NeutrinoListener::shared),
            neutrino_tls: neutrino.is_some_and(NeutrinoListener::shared_tls_enabled),
        }
    }

    /// 没有兼容协议时，原生监听无需窥读或经过队列。
    pub(super) fn split(
        self,
        listener: TcpListener,
    ) -> (TcpIncoming, impl Future<Output = Result<()>>) {
        let mut dispatcher = None;
        let incoming = if self.frp.is_none() && self.neutrino.is_none() {
            TcpIncoming::Listener(listener)
        } else {
            let (sender, receiver) = mpsc::channel(128);
            dispatcher = Some(self.dispatch(listener, sender));
            TcpIncoming::Classified(receiver)
        };
        (incoming, async move {
            match dispatcher {
                Some(task) => task.await,
                None => pending().await,
            }
        })
    }

    async fn dispatch(self, listener: TcpListener, native: mpsc::Sender<TcpStream>) -> Result<()> {
        let routes = Arc::new(self);
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                Some(result) = tasks.join_next() => {
                    if let Err(error) = result {
                        tracing::warn!(%error, "共享控制端口协议识别任务异常");
                    }
                }
                accepted = tunnel_transport::accept_tcp(&listener) => {
                    let (socket, peer) = accepted?;
                    if tasks.len() >= MAX_CLASSIFIERS { continue }
                    let routes = routes.clone();
                    let native = native.clone();
                    tasks.spawn(async move {
                        match classify::classify(&socket).await {
                            Ok(Protocol::Native) => { let _ = native.try_send(socket); }
                            Ok(Protocol::Frp) => routes.send_frp(socket),
                            Ok(Protocol::NeutrinoTls) if !routes.neutrino_tls => routes.send_frp(socket),
                            Ok(protocol) => {
                                if let Some(sender) = &routes.neutrino {
                                    let _ = sender.try_send((socket, protocol == Protocol::NeutrinoTls));
                                }
                            }
                            Err(error) => tracing::debug!(%peer, %error, "共享控制连接未能识别"),
                        }
                    });
                }
            }
        }
    }

    fn send_frp(&self, socket: TcpStream) {
        if let Some(sender) = &self.frp {
            let _ = sender.try_send(socket);
        }
    }
}
