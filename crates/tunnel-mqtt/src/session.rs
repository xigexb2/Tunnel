//! 在已认证的 TLS 流上复用业务字节与主题轮换帧

use std::time::Duration;

use anyhow::{Context, Result, ensure};
use tokio::{
    io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::TlsStream;

use crate::{
    PeerTopics, raw,
    rotation::{self, Control},
    topics::Role,
};

const BUFFER: usize = 64 * 1024;
const DATA: u8 = 0;
const MAX_FRAME: usize = 16 * 1024;
const FRAME_HEADER: usize = 3;
const FRAME_TIMEOUT: Duration = Duration::from_secs(15);
const INITIAL_TIMEOUT: Duration = Duration::from_secs(45);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(30);

/// 等待首轮主题切换，等待被取消时结束启动中的后台会话
pub(crate) async fn start(
    tls: TlsStream<DuplexStream>,
    transport: raw::Transport,
    peer: PeerTopics,
    role: Role,
) -> Result<DuplexStream> {
    let (app, local) = io::duplex(BUFFER);
    let (started, join) = oneshot::channel();
    let mut task = Starting(Some(tokio::spawn(async move {
        if let Err(error) = run(tls, local, transport, peer, role, started).await {
            tracing::debug!(reason = %error, "MQTT 加密会话关闭");
        }
    })));
    timeout(INITIAL_TIMEOUT, join)
        .await
        .context("MQTT 首次主题切换超时")?
        .context("MQTT 首次主题切换失败")?;
    task.0.take();
    Ok(app)
}

struct Starting(Option<JoinHandle<()>>);

impl Drop for Starting {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}

async fn run(
    tls: TlsStream<DuplexStream>,
    app: DuplexStream,
    mut transport: raw::Transport,
    peer: PeerTopics,
    role: Role,
    started: oneshot::Sender<()>,
) -> Result<()> {
    let (tls_rx, tls_tx) = io::split(tls);
    let (app_rx, app_tx) = io::split(app);
    let (in_control, read_controls) = mpsc::channel(2);
    let (write_controls, out_control) = mpsc::channel(2);
    let read = read_frames(tls_rx, app_tx, in_control);
    let write = write_frames(tls_tx, app_rx, out_control);
    tokio::pin!(read, write);
    let read_finished = tokio::select! {
        biased;
        result = &mut read => {
            result?;
            true
        }
        result = &mut write => {
            result?;
            false
        }
        result = rotation::run(&mut transport, peer, role, read_controls, write_controls, started) => {
            return result;
        }
    };
    // 收到任一方向的正常 EOF 后结束主题轮换，继续转发反向数据并等待 Broker 确认
    timeout(CLOSE_TIMEOUT, async {
        if read_finished {
            tokio::try_join!(write, transport.drain())?;
        } else {
            tokio::try_join!(read, transport.drain())?;
        }
        Ok(())
    })
    .await
    .context("MQTT 会话关闭超时")?
}

async fn read_frames(
    mut tls: impl AsyncRead + Unpin,
    mut app: impl AsyncWrite + Unpin,
    control: mpsc::Sender<Control>,
) -> Result<()> {
    let mut buffer = vec![0; MAX_FRAME];
    let mut kind = [0_u8];
    loop {
        // 空闲连接等待帧起始字节，开始读取的帧必须在时限内收全
        if tls.read(&mut kind).await? == 0 {
            return Ok(app.shutdown().await?);
        }
        let kind = kind[0];
        let length = timeout(FRAME_TIMEOUT, async {
            let length = usize::from(tls.read_u16().await?);
            if kind == DATA {
                ensure!((1..=MAX_FRAME).contains(&length), "MQTT 加密数据帧长无效");
            } else {
                ensure!(length == Control::PAYLOAD_LEN, "MQTT 加密控制帧长无效");
            }
            tls.read_exact(&mut buffer[..length]).await?;
            Ok::<_, anyhow::Error>(length)
        })
        .await
        .context("MQTT 加密会话帧读取超时")??;
        if kind == DATA {
            timeout(FRAME_TIMEOUT, app.write_all(&buffer[..length]))
                .await
                .context("MQTT 加密会话应用队列持续满载")??;
        } else {
            let message = Control::decode(kind, &buffer[..length])?;
            // 关闭阶段会先释放轮换任务，此后的控制帧无需交给轮换队列
            let _ = timeout(FRAME_TIMEOUT, control.send(message))
                .await
                .context("MQTT 轮换接收队列持续满载")?;
        }
    }
}

async fn write_frames(
    mut tls: impl AsyncWrite + Unpin,
    mut app: impl AsyncRead + Unpin,
    mut control: mpsc::Receiver<Control>,
) -> Result<()> {
    let mut buffer = vec![0; FRAME_HEADER + MAX_FRAME];
    let mut controls_open = true;
    loop {
        // 控制帧优先写入同一 TLS 流，保持此前已写入字节的相对顺序
        tokio::select! {
            biased;
            message = control.recv(), if controls_open => {
                let Some(message) = message else {
                    controls_open = false;
                    continue;
                };
                let (kind, id) = message.encode();
                let mut frame = [0; FRAME_HEADER + Control::PAYLOAD_LEN];
                frame[FRAME_HEADER..].copy_from_slice(id.as_bytes());
                write_frame(&mut tls, kind, &mut frame).await?;
            }
            length = app.read(&mut buffer[FRAME_HEADER..]) => {
                let length = length?;
                if length == 0 {
                    timeout(FRAME_TIMEOUT, tls.shutdown())
                        .await
                        .context("MQTT 会话 TLS 写方向关闭超时")??;
                    return Ok(());
                }
                write_frame(&mut tls, DATA, &mut buffer[..FRAME_HEADER + length]).await?;
            }
        }
    }
}

async fn write_frame(
    tls: &mut (impl AsyncWrite + Unpin),
    kind: u8,
    frame: &mut [u8],
) -> Result<()> {
    let length = u16::try_from(frame.len() - FRAME_HEADER)?.to_be_bytes();
    frame[..FRAME_HEADER].copy_from_slice(&[kind, length[0], length[1]]);
    timeout(FRAME_TIMEOUT, async {
        tls.write_all(frame).await?;
        tls.flush().await
    })
    .await
    .context("MQTT 加密会话发送超时")??;
    Ok(())
}
