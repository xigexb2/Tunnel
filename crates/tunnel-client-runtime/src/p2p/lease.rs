//! 核验 XTCP 签名租约，并在应用数据读写前检查允许期限。

use anyhow::{Context, Result, bail, ensure};
use ring::signature::{ED25519, UnparsedPublicKey};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    task::{Context as PollContext, Poll},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tunnel_device_identity::ActiveIdentity;
use tunnel_protocol::{
    Response,
    p2p::{
        LEASE_SECONDS,
        lease::{Audience, Lease, Offer},
    },
};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

const CLOCK_SKEW: i64 = 2;

pub(super) struct Verifier {
    offer: Offer,
    sequence: u64,
    issued_at: i64,
}

impl Verifier {
    pub(super) fn bind(
        offer: Offer,
        identity: &ActiveIdentity,
        access_id: Uuid,
        expected_path: Option<&str>,
        (local, remote): (&[u8], &str),
        audience: Audience,
    ) -> Result<Self> {
        let control = tunnel_pki::certificates(&identity.identity.chain)?;
        let control = control.first().context("设备证书链为空")?;
        let own = &offer.scope.peers[audience.index()];
        let other = &offer.scope.peers[1 - audience.index()];
        ensure!(
            offer.key.len() == 32
                && tunnel_pki::fingerprint(&offer.key) == offer.scope.issuer
                && offer.scope.access_id == access_id
                && offer.audience == audience
                && tunnel_protocol::validate_path(&offer.scope.path).is_ok()
                && expected_path.is_none_or(|path| path == offer.scope.path)
                && offer.scope.revision >= 0
                && !offer.scope.owner.is_empty()
                && !own.device.is_empty()
                && !other.device.is_empty()
                && own.device != other.device
                && !own.control_epoch.is_nil()
                && !other.control_epoch.is_nil()
                && own.control_certificate == tunnel_pki::fingerprint(control.as_ref())
                && other.control_certificate.len() == 43
                && own.direct_certificate == tunnel_pki::fingerprint(local)
                && other.direct_certificate == remote,
            "XTCP 签名租约作用域与本次双向身份不符"
        );
        Ok(Self {
            offer,
            sequence: 0,
            issued_at: 0,
        })
    }

    fn verify(&mut self, lease: Lease, prior_expiry: i64) -> Result<i64> {
        let now = tunnel_pki::now();
        ensure!(
            lease.sequence > self.sequence
                && (self.sequence != 0 || lease.sequence == 1)
                && lease.issued_at >= self.issued_at
                && lease.issued_at <= now + CLOCK_SKEW
                && (1..=LEASE_SECONDS).contains(&lease.expires_at.saturating_sub(lease.issued_at))
                && lease.expires_at >= prior_expiry
                && lease.expires_at > now
                && lease.signature.len() == 64,
            "XTCP 签名租约序号或期限无效"
        );
        UnparsedPublicKey::new(&ED25519, &self.offer.key)
            .verify(&self.offer.signing_bytes(&lease), &lease.signature)
            .map_err(|_| anyhow::anyhow!("XTCP 租约签名无效"))?;
        self.sequence = lease.sequence;
        self.issued_at = lease.issued_at;
        Ok(lease.expires_at)
    }
}

pub(super) struct LeaseState {
    verifier: Option<Verifier>,
    expiry: Guard,
}

impl LeaseState {
    pub(super) async fn initial(
        control: &mut Socket,
        expires: i64,
        mut verifier: Option<Verifier>,
    ) -> Result<Self> {
        if let Some(verifier) = &mut verifier {
            let Response::P2pSignedLease { lease } = wire::receive(control).await? else {
                bail!("服务端未发送已协商的签名租约");
            };
            ensure!(
                verifier.verify(lease, expires)? == expires,
                "XTCP 初始授权截止不一致"
            );
        }
        let expiry = Guard::at(expires)?;
        Ok(Self { verifier, expiry })
    }

    pub(super) fn guard(&self) -> Guard {
        self.expiry.clone()
    }

    pub(super) fn update(&mut self, frame: Option<Response>) -> Result<()> {
        self.expiry.check()?;
        let last = self.expiry.expires();
        let expires = match (self.verifier.as_mut(), frame) {
            (Some(verifier), Some(Response::P2pSignedLease { lease })) => {
                verifier.verify(lease, last)?
            }
            (None, Some(Response::P2pLease { expires_at })) if expires_at >= last => expires_at,
            _ => bail!("XTCP 续租信令结束或与已协商租约不符"),
        };
        if expires > last {
            self.expiry.publish(expires)?;
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(super) struct Guard(Arc<Deadline>);

struct Deadline {
    origin: Instant,
    ticks: AtomicU64,
    epoch: AtomicI64,
}

impl Guard {
    fn at(expires: i64) -> Result<Self> {
        let guard = Self(Arc::new(Deadline {
            origin: Instant::now(),
            ticks: AtomicU64::new(0),
            epoch: AtomicI64::new(0),
        }));
        guard.publish(expires)?;
        Ok(guard)
    }

    fn publish(&self, expires: i64) -> Result<()> {
        let remaining = expires.saturating_sub(tunnel_pki::now());
        ensure!(
            (1..=LEASE_SECONDS).contains(&remaining),
            "XTCP 授权期限超出允许范围"
        );
        let ticks = self.0.origin.elapsed() + Duration::from_secs(remaining as u64);
        self.0
            .ticks
            .store(u64::try_from(ticks.as_nanos())?, Ordering::Release);
        self.0.epoch.store(expires, Ordering::Release);
        Ok(())
    }

    fn expires(&self) -> i64 {
        self.0.epoch.load(Ordering::Acquire)
    }

    pub(super) fn deadline(&self) -> tokio::time::Instant {
        let monotonic = self.0.origin + Duration::from_nanos(self.0.ticks.load(Ordering::Acquire));
        tokio::time::Instant::from_std(monotonic)
    }

    pub(super) fn check(&self) -> io::Result<()> {
        if tunnel_pki::now() >= self.expires() || tokio::time::Instant::now() >= self.deadline() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "XTCP 直连租约已过期",
            ));
        }
        Ok(())
    }

    pub(super) fn wrap<T>(&self, inner: T) -> Stream<'_, T> {
        Stream { guard: self, inner }
    }
}

pub(super) struct Stream<'a, T> {
    guard: &'a Guard,
    inner: T,
}

impl<T: AsyncRead + Unpin> AsyncRead for Stream<'_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.guard.check()?;
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Stream<'_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.guard.check()?;
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        self.guard.check()?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        self.guard.check()?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
