//! 将通过身份认证的连接分发到控制、访问者和工作中继处理程序。

use super::{AcceptedDevice, Negotiated, visitor};
use crate::{
    P2pIngress, ServerHooks, WorkOrigin, WorkTransport, bind,
    control::control,
    p2p,
    work_mux::{self, AuthorizedWork, WorkSession},
};
use anyhow::{Context, Result, bail};
use std::sync::Arc;
use tunnel_protocol::{CONTROL, RELAY, Request, Response};
use tunnel_session::State;
use tunnel_storage as store;
use tunnel_transport::{self as wire, Socket};

pub(super) async fn serve_negotiated(
    state: Arc<State>,
    negotiated: Negotiated,
    identity: AcceptedDevice,
    p2p: &P2pIngress,
    (token, hooks): (&wire::TransportTokenGate, &ServerHooks),
) -> Result<()> {
    let Negotiated {
        mut socket,
        path,
        mut capabilities,
        access_token,
        work,
    } = negotiated;
    let AcceptedDevice {
        fingerprint,
        device_use,
        server_expires,
        source,
        local_port,
    } = identity;
    if work.features.multiplex {
        let (device, expires) = store::authorize(&state.db, &fingerprint).await?;
        return work_mux::serve(
            state,
            socket,
            token,
            WorkSession {
                identity: AuthorizedWork {
                    device,
                    fingerprint,
                    device_use,
                    expires: expires.min(server_expires),
                },
                authorization: work.authorization,
                compression: work.features.compression,
                hooks: hooks.clone(),
                source,
                transport: WorkTransport::Wss,
            },
        )
        .await;
    }
    let request: Request = {
        let _waiting = (path == RELAY).then(|| {
            state
                .work_metrics
                .relay
                .waiting(WorkTransport::Wss.protocol())
        });
        wire::receive(&mut socket).await?
    };
    let (device, expires) =
        if path == CONTROL && matches!(request, Request::Control | Request::ControlManaged) {
            store::authorize_control(&state.db, &fingerprint).await?
        } else {
            store::authorize(&state.db, &fingerprint).await?
        };
    let oidc_expiry = if path != RELAY {
        match hooks.oidc_expires(
            access_token.as_ref().and_then(|token| token.to_str().ok()),
            &device.id,
        ) {
            Ok(expiry) => expiry,
            Err(_) => {
                tracing::debug!(device_id = %device.id, "设备 OIDC 验证失败");
                return wire::send(
                    &mut socket,
                    &Response::Error {
                        message: "设备 OIDC 验证失败".into(),
                    },
                )
                .await;
            }
        }
    } else {
        None
    };
    let expires = expires
        .min(server_expires)
        .min(oidc_expiry.unwrap_or(i64::MAX));
    match request {
        request @ (Request::P2pTrafficReplay { .. } | Request::P2pProviderReplay { .. })
            if path == CONTROL =>
        {
            p2p::replay::submit((&state, socket, device, expires), request).await
        }
        Request::PublishMapping { .. } if path == CONTROL => {
            wire::send(
                &mut socket,
                &Response::MappingPublishRejected {
                    reason: tunnel_protocol::mapping_source::Rejection::Forbidden,
                },
            )
            .await
        }
        Request::Renew { csr } if path == CONTROL => {
            let result = state
                .db
                .issue_device_rotation(&state.issuer, &device.id, &fingerprint, None, csr)
                .await;
            finish_issue(socket, result).await
        }
        Request::RenewIdentity { operation_id, csr } if path == CONTROL => {
            let result = state
                .db
                .issue_device_rotation(
                    &state.issuer,
                    &device.id,
                    &fingerprint,
                    Some(operation_id),
                    csr,
                )
                .await;
            finish_issue(socket, result).await
        }
        request @ (Request::Control | Request::ControlManaged) if path == CONTROL => {
            capabilities.managed = matches!(request, Request::ControlManaged);
            control(
                state,
                socket,
                device,
                fingerprint,
                expires,
                (capabilities, device_use),
                (source, hooks),
            )
            .await
        }
        Request::P2pProvider { access_id, .. } if path == CONTROL => {
            let peer = p2p::Peer::authenticated(
                socket,
                device,
                fingerprint,
                (expires, source.ip(), local_port),
                &capabilities,
            );
            p2p.provider(&state, access_id, peer).await
        }
        request @ (Request::Bind { .. } | Request::BindVersioned { .. }) if path == RELAY => {
            bind(
                state,
                socket,
                device,
                &fingerprint,
                tunnel_protocol::snapshot::WorkBinding::from_request(request)
                    .context("工作票据格式无效")?,
                (expires, device_use),
                WorkOrigin {
                    hooks,
                    source,
                    transport: WorkTransport::Wss,
                },
            )
            .await
        }
        request @ (Request::P2pVisitManaged { .. } | Request::VisitManaged { .. })
            if !matches!(path.as_str(), CONTROL | RELAY) =>
        {
            visitor::dispatch(
                state,
                socket,
                device,
                request,
                visitor::Session {
                    path,
                    capabilities,
                    expires,
                    fingerprint,
                    device_use,
                    source: source.ip(),
                    local_port,
                    p2p,
                    hooks,
                },
            )
            .await
        }
        Request::Visit { .. } | Request::VisitPrivate { .. } | Request::P2pVisit { .. } => {
            wire::send(
                &mut socket,
                &Response::Error {
                    message: "访问者需要服务端分配的托管租约".into(),
                },
            )
            .await
        }
        _ => bail!("请求与路由角色不匹配"),
    }
}

async fn finish_issue(mut socket: Socket, result: Result<store::Issued>) -> Result<()> {
    let response = match result {
        Ok(cert) => Response::Certificate {
            chain: cert.chain,
            expires_at: cert.expires,
        },
        Err(error) => {
            tracing::debug!(%error, "证书请求失败");
            Response::Error {
                message: "证书申请被拒绝".into(),
            }
        }
    };
    wire::send(&mut socket, &response).await
}
