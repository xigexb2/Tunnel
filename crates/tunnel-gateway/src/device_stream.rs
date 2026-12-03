//! 将设备吊销信号随经过双向 TLS 的字节流移交到控制面和数据面。

use anyhow::{Result, ensure};
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tunnel_session::{DeviceUse, State};
use tunnel_transport::Io;

type Cancelled = Pin<Box<dyn Future<Output = ()> + Send>>;

pub(super) async fn certificate_use(
    state: &State,
    fingerprint: &str,
    mqtt: bool,
) -> Result<DeviceUse> {
    let device = state.db.certificate_device(fingerprint).await?;
    ensure!(
        state.db.client_mqtt_access(&device).await?.is_some() == mqtt,
        "当前入口与客户端登记的接入方式不一致"
    );
    register_use(state, &device, fingerprint).await
}

pub(super) async fn register_use(
    state: &State,
    device: &str,
    fingerprint: &str,
) -> Result<DeviceUse> {
    let device_use = state.register_certificate_use(device, fingerprint);
    ensure!(
        !state.db.device_admission_blocked(device).await? && !device_use.is_revoked(),
        "设备已吊销"
    );
    Ok(device_use)
}

/// 两个方向分别登记唤醒，避免双工转发覆盖另一方向的等待者。
pub(super) struct DeviceStream {
    io: Box<dyn Io>,
    device: DeviceUse,
    read_cancelled: Cancelled,
    write_cancelled: Cancelled,
}

impl DeviceStream {
    pub(super) fn new(io: Box<dyn Io>, device: DeviceUse) -> Self {
        let read_use = device.clone();
        Self {
            io,
            device: device.clone(),
            read_cancelled: Box::pin(async move { read_use.cancelled().await }),
            write_cancelled: Box::pin(async move { device.cancelled().await }),
        }
    }
}

fn check(revoked: bool, cancelled: &mut Cancelled, cx: &mut Context<'_>) -> io::Result<()> {
    if revoked || cancelled.as_mut().poll(cx).is_ready() {
        Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "设备已吊销",
        ))
    } else {
        Ok(())
    }
}

impl AsyncRead for DeviceStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        check(self.device.is_revoked(), &mut self.read_cancelled, cx)?;
        Pin::new(&mut self.io).poll_read(cx, buffer)
    }
}

impl AsyncWrite for DeviceStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        check(self.device.is_revoked(), &mut self.write_cancelled, cx)?;
        Pin::new(&mut self.io).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        check(self.device.is_revoked(), &mut self.write_cancelled, cx)?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        check(self.device.is_revoked(), &mut self.write_cancelled, cx)?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
