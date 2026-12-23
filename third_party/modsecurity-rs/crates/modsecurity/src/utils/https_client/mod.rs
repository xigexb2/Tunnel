//! A minimal HTTP(S) client used by `SecRemoteRules`, the remote
//! `@pmFromFile`/`@ipMatchFromFile` resources and the HTTPS audit log
//! writer. Without the `https-client` feature every request fails.

use std::time::Duration;

#[cfg(feature = "https-client")]
mod agent;
#[cfg(not(feature = "https-client"))]
mod disabled;

#[cfg(feature = "https-client")]
pub use self::agent::HttpsAgent;
#[cfg(not(feature = "https-client"))]
pub use self::disabled::HttpsAgent;

/// What a request sends besides its URL.
#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(not(feature = "https-client"), allow(dead_code))] // Nothing is sent without the client.
pub struct Request<'a> {
    /// The value of the `ModSec-key` header.
    pub key: Option<&'a str>,
    /// A body to POST, and its content type. Without one the request is a
    /// GET.
    pub body: Option<(&'a [u8], &'a str)>,
}

/// How long a download made when the rules load may take (a remote rule
/// set, a remote list): the whole request, from the connection to the
/// last byte of the answer.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Fetches `uri` with a connection of its own, in [`DOWNLOAD_TIMEOUT`] at
/// most. See [`HttpsAgent::fetch`].
pub fn fetch(uri: &str, request: Request<'_>) -> Result<Vec<u8>, String> {
    HttpsAgent::new(DOWNLOAD_TIMEOUT).fetch(uri, request)
}

/// A server for the tests of the HTTPS client and of what uses it.
#[cfg(all(test, feature = "https-client"))]
pub(crate) mod test_server {
    /// A server for one request: answers `status` with `body`, and gives
    /// back the request it read (head and body).
    pub(crate) fn serve_once(status: &str, body: Vec<u8>) -> (String, std::thread::JoinHandle<Vec<u8>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/rules.conf", listener.local_addr().unwrap());
        let status = status.to_string();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            // The head, then as much body as its Content-Length says.
            loop {
                let n = stream.read(&mut buf).unwrap();
                request.extend_from_slice(&buf[..n]);
                let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map_or(0, |v| v.trim().parse::<usize>().unwrap());
                if request.len() >= end + 4 + length || n == 0 {
                    break;
                }
            }
            let head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(&body).unwrap();
            request
        });
        (url, server)
    }
}
