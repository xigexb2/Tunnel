//! 管理员读取和提交兼容入口设置，凭据编辑使用一次性加密信封

use super::{CompatClients, Protocol, certificates, jks, store::unavailable};
use crate::{
    Api, ApiError,
    credential_input::{Envelope, decrypt_bounded},
    role_permissions::admin_session,
    write_guard,
};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, FromRequest, Request, State as AppState},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, de::DeserializeOwned};
use std::sync::Arc;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use zeroize::Zeroizing;

const MAX_CLEAR_BYTES: usize = 512 * 1024;
const MAX_FORM_BYTES: usize = MAX_CLEAR_BYTES * 4 / 3 + 1024;
const MAX_PASSWORD_FORM_BYTES: usize = 8 * 1024;

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/v1/settings/compat-clients/frp",
            get(settings)
                .put(update)
                .layer::<_, std::convert::Infallible>(Extension(Protocol::Frp))
                .layer(DefaultBodyLimit::max(MAX_FORM_BYTES)),
        )
        .route(
            "/api/v1/settings/compat-clients/neutrino",
            get(settings)
                .put(update)
                .layer::<_, std::convert::Infallible>(Extension(Protocol::Neutrino))
                .layer(DefaultBodyLimit::max(MAX_FORM_BYTES)),
        )
        .route(
            "/api/v1/settings/compat-clients/frp/reveal",
            post(reveal).layer(Extension(Protocol::Frp)),
        )
        .route(
            "/api/v1/settings/compat-clients/neutrino/reveal",
            post(reveal).layer(Extension(Protocol::Neutrino)),
        )
        .route(
            "/api/v1/settings/compat-clients/neutrino/truststore",
            post(truststore).layer(DefaultBodyLimit::max(MAX_PASSWORD_FORM_BYTES * 2)),
        )
        .merge(certificates::router())
}

async fn settings(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<CompatClients>,
    Extension(protocol): Extension<Protocol>,
    headers: HeaderMap,
) -> Api {
    admin_session(&state, &headers).await?;
    let (frp, neutrino) = store.load().await.map_err(unavailable)?;
    let view = match protocol {
        Protocol::Frp => frp.view().map_err(unavailable)?,
        Protocol::Neutrino => neutrino.view(),
    };
    Ok(Json(store.with_runtime(protocol, view)))
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<CompatClients>,
    Extension(protocol): Extension<Protocol>,
    Extension(native): Extension<Arc<NativeIngress>>,
    request: Request,
) -> Api {
    write_guard(request.headers())?;
    let admin = admin_session(&state, request.headers()).await?;
    let result = match protocol {
        Protocol::Frp => {
            store
                .update_frp(
                    envelope(request, MAX_CLEAR_BYTES).await?,
                    admin.username,
                    native,
                )
                .await?
        }
        Protocol::Neutrino => {
            store
                .update_neutrino(
                    envelope(request, MAX_CLEAR_BYTES).await?,
                    admin.username,
                    native,
                )
                .await?
        }
    };
    Ok(Json(result))
}

async fn reveal(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<CompatClients>,
    Extension(protocol): Extension<Protocol>,
    headers: HeaderMap,
) -> Api {
    write_guard(&headers)?;
    let admin = admin_session(&state, &headers).await?;
    let (frp, neutrino) = store.load().await.map_err(unavailable)?;
    let material = match protocol {
        Protocol::Frp => frp.reveal(),
        Protocol::Neutrino => neutrino.reveal(),
    };
    state.history.operation(
        &admin.username,
        protocol.resource(),
        "reveal_compat_client_material",
        "success",
    );
    Ok(Json(material))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TruststoreInput {
    password: Zeroizing<String>,
    revision: Option<u64>,
}

async fn truststore(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<CompatClients>,
    request: Request,
) -> Result<Response, ApiError> {
    write_guard(request.headers())?;
    let admin = admin_session(&state, request.headers()).await?;
    let TruststoreInput { password, revision } = envelope(request, MAX_PASSWORD_FORM_BYTES).await?;
    let (_, neutrino) = store.load().await.map_err(unavailable)?;
    if revision.is_some_and(|expected| expected != neutrino.revision) {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "中微子设置已更新，请刷新后重新下载信任库",
        ));
    }
    let cert = neutrino
        .tls_cert_pem
        .ok_or(ApiError(StatusCode::NOT_FOUND, "中微子尚未保存 TLS 证书"))?;
    let bytes = tokio::task::spawn_blocking(move || jks::export(&cert, &password))
        .await
        .map_err(unavailable)?
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "证书或 JKS 密码无效"))?;
    state.history.operation(
        &admin.username,
        Protocol::Neutrino.resource(),
        "export_compat_client_truststore",
        "success",
    );
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"neutrino-trust.jks\"",
            ),
        ],
        bytes,
    )
        .into_response())
}

async fn envelope<T: DeserializeOwned>(request: Request, limit: usize) -> Result<T, ApiError> {
    let (parts, body) = request.into_parts();
    let Json(envelope) =
        Json::<Envelope>::from_request(Request::from_parts(parts.clone(), body), &())
            .await
            .map_err(|error| ApiError(error.status(), "请重新提交加密的兼容客户端配置"))?;
    decrypt_bounded(&parts, envelope, limit)
}
