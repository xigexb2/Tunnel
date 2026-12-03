//! 在已认证的 MQTT 安全通道内复用控制和工作流。

use super::multiplex::{Carrier, Open, carrier, run_client};
use crate::Io;
use anyhow::{Context, Result, bail};
use std::{future::poll_fn, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};
use tokio_util::compat::FuturesAsyncReadCompatExt;
use yamux::Mode;

const STREAM_LIMIT: usize = 258;
const OPEN_QUEUE: usize = 64;
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum BridgeStreamKind {
    Control = 1,
    Work = 2,
    Renew = 3,
}

impl BridgeStreamKind {
    pub async fn receive(stream: &mut dyn Io) -> Result<Self> {
        match timeout(OPEN_TIMEOUT, stream.read_u8()).await?? {
            1 => Ok(Self::Control),
            2 => Ok(Self::Work),
            3 => Ok(Self::Renew),
            _ => bail!("MQTT 子流用途无效"),
        }
    }
}

pub struct BridgeClient {
    handle: BridgeHandle,
    driver: JoinHandle<()>,
}

#[derive(Clone)]
pub struct BridgeHandle(mpsc::Sender<Open>);

impl BridgeClient {
    pub fn new(stream: Box<dyn Io>) -> Self {
        let connection = carrier(stream, Mode::Client, STREAM_LIMIT);
        let (requests, pending) = mpsc::channel(OPEN_QUEUE);
        let driver = tokio::spawn(async move {
            if let Err(error) = run_client(connection, pending).await {
                tracing::debug!(%error, "MQTT 子流承载已结束");
            }
        });
        Self {
            handle: BridgeHandle(requests),
            driver,
        }
    }

    pub fn handle(&self) -> BridgeHandle {
        self.handle.clone()
    }
}

impl Drop for BridgeClient {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl BridgeHandle {
    pub async fn open(&self, kind: BridgeStreamKind) -> Result<Box<dyn Io>> {
        timeout(OPEN_TIMEOUT, async {
            let (send, receive) = oneshot::channel();
            self.0.try_send(send).context("MQTT 子流打开队列不可用")?;
            let mut stream = receive.await.context("MQTT 子流承载已结束")??.compat();
            stream.write_u8(kind as u8).await?;
            stream.flush().await?;
            Ok(Box::new(stream) as Box<dyn Io>)
        })
        .await
        .context("打开 MQTT 子流超时")?
    }
}

pub struct BridgeServer(Carrier);

impl BridgeServer {
    pub fn new(stream: Box<dyn Io>) -> Self {
        Self(carrier(stream, Mode::Server, STREAM_LIMIT))
    }

    pub async fn accept(&mut self) -> Result<Option<Box<dyn Io>>> {
        Ok(poll_fn(|cx| self.0.poll_next_inbound(cx))
            .await
            .transpose()?
            .map(|stream| Box::new(stream.compat()) as Box<dyn Io>))
    }
}
