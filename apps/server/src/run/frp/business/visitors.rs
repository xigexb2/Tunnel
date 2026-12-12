//! STCP 和 SUDP 来访连接认证及数据转发。

use super::{BoxStream, Business, FrpSession, HEADER_TIMEOUT, Protocol, Route, wrap_payload};
use crate::run::frp::control::reject_plain;
use anyhow::{Context, Result, ensure};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, copy_bidirectional, split},
    time::timeout,
};
use tunnel_frp::{
    Error, FrpCodec, Message, NewVisitorConn, NewVisitorConnResp, Ping, udp::PacketCodec,
    verify_auth_key,
};

const VISITOR_CLOCK_SKEW: u64 = 90;
const UDP_READ_TIMEOUT: Duration = Duration::from_secs(60);

impl Business {
    pub(in crate::run::frp) async fn serve_visitor(
        &self,
        mut connection: FrpCodec<BoxStream>,
        request: NewVisitorConn,
        visitor: Arc<FrpSession>,
        peer: SocketAddr,
        local: SocketAddr,
    ) -> Result<()> {
        let admission = self.admit_visitor(&request, &visitor).and_then(|route| {
            let permit = self.slots.clone().try_acquire_owned()?;
            Ok((route, permit))
        });
        let error = if admission.is_err() {
            "FRP 私有代理来访连接被拒绝"
        } else {
            ""
        };
        let response = Message::NewVisitorConnResp(NewVisitorConnResp {
            proxy_name: request.proxy_name,
            error: error.into(),
        });
        let (route, _permit) = match admission {
            Ok(admission) => admission,
            Err(error) => {
                reject_plain(connection, response).await?;
                return Err(error);
            }
        };
        timeout(HEADER_TIMEOUT, connection.write_message(&response)).await??;
        let visitor_wire = connection.protocol();
        let mut incoming = wrap_payload(
            connection.into_inner(),
            route.proxy.sk.as_bytes(),
            request.use_encryption,
            request.use_compression,
        )?;
        let (mut work, provider_wire) = route.open(Some(peer), Some(local)).await?;
        tokio::select! {
            biased;
            _ = route.stopped.cancelled() => Ok(()),
            _ = visitor.cancellation().cancelled() => Ok(()),
            result = async {
                if route.proxy.proxy_type == "sudp" {
                    let visitor_binary = visitor.udp_binary();
                    let provider_binary = route.session.udp_binary();
                    if (visitor_wire, visitor_binary) != (provider_wire, provider_binary) {
                        let visitor_codec = PacketCodec::new(visitor_wire, visitor_binary);
                        let provider_codec = PacketCodec::new(provider_wire, provider_binary);
                        let (mut visitor_read, mut visitor_write) = split(incoming);
                        let (mut provider_read, mut provider_write) = split(work);
                        return tokio::select! {
                            result = relay_datagrams(&mut visitor_read, &mut provider_write, visitor_codec, provider_codec, provider_wire) => result,
                            result = relay_datagrams(&mut provider_read, &mut visitor_write, provider_codec, visitor_codec, visitor_wire) => result,
                        };
                    }
                }
                copy_bidirectional(&mut incoming, &mut work).await?;
                Ok(())
            } => result,
        }
    }

    fn admit_visitor(&self, request: &NewVisitorConn, visitor: &FrpSession) -> Result<Arc<Route>> {
        let route = self
            .resolve(Protocol::Private, &request.proxy_name, "", "")
            .context("FRP 私有代理不存在")?;
        let timestamp = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
        ensure!(
            timestamp.abs_diff(request.timestamp) <= VISITOR_CLOCK_SKEW
                && verify_auth_key(&route.proxy.sk, request.timestamp, &request.sign_key),
            "FRP 私有代理签名无效"
        );
        let visitor_user = visitor.user();
        let allowed = if route.proxy.allow_users.is_empty() {
            visitor_user == route.session.user()
        } else {
            route
                .proxy
                .allow_users
                .iter()
                .any(|user| user == "*" || user == visitor_user)
        };
        ensure!(allowed, "FRP 私有代理来访用户无权访问");
        Ok(route)
    }
}

async fn relay_datagrams<R, W>(
    reader: &mut R,
    writer: &mut W,
    input: PacketCodec,
    output: PacketCodec,
    output_wire: tunnel_frp::WireProtocol,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let packet = timeout(UDP_READ_TIMEOUT, input.read(reader)).await??;
        match packet {
            Some(packet) => match timeout(HEADER_TIMEOUT, output.write(writer, &packet)).await? {
                Ok(()) | Err(Error::FrameTooLarge(_)) => {}
                Err(error) => return Err(error.into()),
            },
            None => {
                timeout(
                    HEADER_TIMEOUT,
                    FrpCodec::new(&mut *writer, output_wire)
                        .write_message_after_handshake(&Message::Ping(Ping::default())),
                )
                .await??
            }
        }
    }
}
