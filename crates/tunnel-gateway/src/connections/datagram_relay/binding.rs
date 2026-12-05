//! 验证 QUIC 和 KCP 工作流的升级请求，将已认证的流交给票据绑定流程

use crate::{
    WorkOrigin, WorkTransport, bind,
    work_mux::{self, AuthorizedWork, WorkSession},
};
use anyhow::{Context, Result, ensure};
use std::sync::Arc;
use tokio::time::timeout;
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{Request as HttpRequest, Response as HttpResponse},
        http::{HeaderValue, StatusCode},
    },
};
use tunnel_pki as pki;
use tunnel_protocol::{
    RELAY, RELAY_WS_PROTOCOL, binary::envelope::Protocol, snapshot::WorkBinding,
};
use tunnel_session::{DeviceUse, State};
use tunnel_storage as store;
use tunnel_transport::{self as wire, Io, TransportTokenGate};

pub(super) async fn bind_stream(
    stream: Box<dyn Io>,
    state: Arc<State>,
    fingerprint: &str,
    server_expires: i64,
    device_use: DeviceUse,
    token: &TransportTokenGate,
    origin: WorkOrigin<'_>,
) -> Result<()> {
    ensure!(server_expires > pki::now(), "服务端证书已过期");
    let stream: Box<dyn Io> = Box::new(crate::device_stream::DeviceStream::new(
        stream,
        device_use.clone(),
    ));
    let mut work = work_mux::Upgrade::default();
    #[expect(clippy::result_large_err)]
    let handshake = |req: &HttpRequest, mut res: HttpResponse| {
        if req.uri().path() != RELAY
            || req.uri().query().is_some()
            || req
                .headers()
                .get("sec-websocket-protocol")
                .is_none_or(|value| value != RELAY_WS_PROTOCOL)
            || !token.authorizes(req.headers())
        {
            let mut rejected = tokio_tungstenite::tungstenite::http::Response::new(None);
            *rejected.status_mut() = StatusCode::FORBIDDEN;
            return Err(rejected);
        }
        crate::protocol_version::respond(req.headers(), &mut res)?;
        work = work_mux::respond(
            req.headers(),
            &mut res,
            matches!(origin.transport, WorkTransport::Kcp),
        )?;
        res.headers_mut().insert(
            "sec-websocket-protocol",
            HeaderValue::from_static(RELAY_WS_PROTOCOL),
        );
        Ok(res)
    };

    let stream = timeout(
        state.relay_handshake_timeout,
        accept_hdr_async_with_config(stream, handshake, Some(wire::limits())),
    )
    .await??;
    let mut socket = wire::Socket::websocket(stream)
        .with_protocol(Protocol::Relay)
        .with_relay_compression(work.features.compression);
    if work.features.multiplex {
        let (device, expires) = store::authorize(&state.db, fingerprint).await?;
        return work_mux::serve(
            state,
            socket,
            token,
            WorkSession {
                identity: AuthorizedWork {
                    device,
                    fingerprint: fingerprint.to_owned(),
                    device_use,
                    expires: expires.min(server_expires),
                },
                authorization: work.authorization,
                compression: work.features.compression,
                hooks: origin.hooks.clone(),
                source: origin.source,
                transport: origin.transport,
            },
        )
        .await;
    }
    let binding = {
        let _waiting = state
            .work_metrics
            .relay
            .waiting(origin.transport.protocol());
        WorkBinding::from_request(wire::receive(&mut socket).await?)
            .context("中继入口只接受工作连接绑定")?
    };
    let (device, expires) = store::authorize(&state.db, fingerprint).await?;
    bind(
        state,
        socket,
        device,
        fingerprint,
        binding,
        (expires.min(server_expires), device_use),
        origin,
    )
    .await
}
