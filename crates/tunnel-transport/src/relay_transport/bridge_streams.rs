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

/// MQTT 子流的线上用途字节，发送后由网关选取对应处理流程
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum BridgeStreamKind {
    Control = 1,
    Work = 2,
    Renew = 3,
}

impl BridgeStreamKind {
    /// 在五秒内读取用途，遇到未知值或提前关闭返回错误
    pub async fn receive(stream: &mut dyn Io) -> Result<Self> {
        match timeout(OPEN_TIMEOUT, stream.read_u8()).await?? {
            1 => Ok(Self::Control),
            2 => Ok(Self::Work),
            3 => Ok(Self::Renew),
            _ => bail!("MQTT 子流用途无效"),
        }
    }
}

/// 独占客户端复用驱动，释放时取消驱动及承载上的所有子流
pub struct BridgeClient {
    handle: BridgeHandle,
    driver: JoinHandle<()>,
}

/// 可并发提交子流请求的句柄，随承载驱动结束而关闭
#[derive(Clone)]
pub struct BridgeHandle(mpsc::Sender<Open>);

impl BridgeClient {
    /// 接管已经完成认证的字节流，并启动有界复用驱动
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

    /// 返回供控制、换证和工作任务共享的子流打开句柄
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
    /// 打开子流并发送用途字节，队列满时立即失败，发送和刷新共用五秒期限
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

/// 服务端复用驱动，持续轮询以推进入站子流和承载读写
pub struct BridgeServer(Carrier);

impl BridgeServer {
    /// 接管已经完成认证的 MQTT 字节流
    pub fn new(stream: Box<dyn Io>) -> Self {
        Self(carrier(stream, Mode::Server, STREAM_LIMIT))
    }

    /// 接收下一条入站子流，整个承载结束时返回 `None`
    pub async fn accept(&mut self) -> Result<Option<Box<dyn Io>>> {
        Ok(poll_fn(|cx| self.0.poll_next_inbound(cx))
            .await
            .transpose()?
            .map(|stream| Box::new(stream.compat()) as Box<dyn Io>))
    }
}
