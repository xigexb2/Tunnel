//! The HTTPS client of a build without the `https-client` feature: nothing
//! can be fetched.

use std::time::Duration;

use super::Request;

/// An agent whose every request fails.
#[derive(Debug)]
pub struct HttpsAgent;

impl HttpsAgent {
    pub fn new(_timeout: Duration) -> Self {
        HttpsAgent
    }

    /// Fails: there is no client.
    pub fn post_form(&self, _uri: &str, _body: &[u8]) -> Result<Vec<u8>, String> {
        Err("Not compiled with HTTPS client support".to_string())
    }

    /// Fails: there is no client.
    pub fn fetch(&self, _uri: &str, _request: Request<'_>) -> Result<Vec<u8>, String> {
        Err("Not compiled with HTTPS client support".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Request, fetch};

    #[test]
    fn nothing_is_fetched_without_the_client() {
        assert_eq!(
            fetch("https://localhost/", Request::default()).unwrap_err(),
            "Not compiled with HTTPS client support"
        );
    }
}
