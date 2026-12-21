use hudsucker::hyper::Request;
use hudsucker::rustls::server::ClientHello;
use hudsucker::{Body, HttpContext, HttpHandler};

/// Phase 1 tunnels the bytes. Returning false keeps TLS decryption off.
pub const fn decrypts() -> bool {
    false
}

#[derive(Clone)]
pub struct Handler;

impl HttpHandler for Handler {
    async fn should_intercept_connect(&mut self, _ctx: &HttpContext, _req: &Request<Body>) -> bool {
        decrypts()
    }

    async fn should_intercept_tls(
        &mut self,
        _ctx: &HttpContext,
        _client_hello: ClientHello<'_>,
    ) -> bool {
        decrypts()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn does_not_decrypt() {
        assert!(!decrypts());
    }
}
