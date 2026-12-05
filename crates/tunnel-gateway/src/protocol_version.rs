//! 认证完成后才声明服务端当前协议代次。

use tokio_tungstenite::tungstenite::{
    handshake::server::{ErrorResponse, Response},
    http::{HeaderMap, StatusCode},
};
use tunnel_protocol::PEER_GENERATION_HEADER;
use tunnel_transport::{PeerGenerationError, generation_header, peer_generation};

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
                PeerGenerationError::Unsupported(_) => StatusCode::CONFLICT,
            };
            *response.status_mut() = status;
            Err(response)
        }
    }
}
