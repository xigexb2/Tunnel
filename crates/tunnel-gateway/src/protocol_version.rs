//! 认证完成后才声明服务端支持的兼容代次

use tokio_tungstenite::tungstenite::{
    handshake::server::{ErrorResponse, Response},
    http::{HeaderMap, HeaderValue, StatusCode},
};
use tunnel_protocol::{PEER_GENERATION_HEADER, PEER_WINDOW_HEADER};
use tunnel_transport::{PeerGenerationError, generation_header, peer_generation, version_window};

#[expect(clippy::result_large_err)]
pub(super) fn respond(request: &HeaderMap, response: &mut Response) -> Result<u8, ErrorResponse> {
    match peer_generation(request) {
        Ok(generation) => {
            response
                .headers_mut()
                .insert(PEER_GENERATION_HEADER, generation_header());
            Ok(generation)
        }
        Err(error) => {
            let mut response = ErrorResponse::new(Some(error.to_string()));
            let status = match error {
                PeerGenerationError::Invalid => StatusCode::BAD_REQUEST,
                PeerGenerationError::Unsupported(_) => {
                    if let Ok(window) = HeaderValue::from_str(&version_window()) {
                        response.headers_mut().insert(PEER_WINDOW_HEADER, window);
                    }
                    StatusCode::CONFLICT
                }
            };
            *response.status_mut() = status;
            Err(response)
        }
    }
}
