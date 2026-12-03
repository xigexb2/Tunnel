//! 校验 WSS 客户端在双向 TLS 内声明的设备配置

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::sync::Arc;
use tokio_tungstenite::tungstenite::{
    handshake::server::{ErrorResponse, Response},
    http::{HeaderMap, HeaderValue, StatusCode},
};
use tunnel_protocol::{
    binary,
    device_profile::{DeviceProfile, PROFILE_HEADER, PROFILE_MAX_ENCODED},
};

#[expect(clippy::result_large_err)]
pub(super) fn negotiate(
    headers: &HeaderMap,
    response: &mut Response,
) -> Result<Option<Arc<DeviceProfile>>, ErrorResponse> {
    let mut values = headers.get_all(PROFILE_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() || value.as_bytes().len() > PROFILE_MAX_ENCODED {
        return Err(invalid());
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value.as_bytes())
        .map_err(|_| invalid())?;
    let profile: DeviceProfile = binary::decode(&bytes).map_err(|_| invalid())?;
    profile.validate().map_err(|_| invalid())?;
    response
        .headers_mut()
        .insert(PROFILE_HEADER, HeaderValue::from_static("1"));
    Ok(Some(Arc::new(profile)))
}

fn invalid() -> ErrorResponse {
    let mut error = ErrorResponse::new(Some("设备公开配置无效".into()));
    *error.status_mut() = StatusCode::BAD_REQUEST;
    error
}
