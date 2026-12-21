use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use hudsucker::hyper::{Request, Response, StatusCode};
use hudsucker::rustls::server::ClientHello;
use hudsucker::{Body, HttpContext, HttpHandler, RequestOrResponse};

use crate::allow::{self, RejectLog};

/// Phase 1 tunnels the bytes. Returning false keeps TLS decryption off.
pub const fn decrypts() -> bool {
    false
}

#[derive(Clone)]
pub struct Handler {
    allow: Arc<HashSet<IpAddr>>,
    rejected: RejectLog,
}

impl Handler {
    pub fn new(allow: impl IntoIterator<Item = IpAddr>) -> Self {
        Self {
            allow: Arc::new(allow.into_iter().collect()),
            rejected: RejectLog::default(),
        }
    }
}

fn forbidden() -> Response<Body> {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .body(Body::empty())
        .expect("forbidden response")
}

impl HttpHandler for Handler {
    async fn handle_request(&mut self, ctx: &HttpContext, req: Request<Body>) -> RequestOrResponse {
        let ip = ctx.client_addr.ip();
        if !allow::is_allowed(ip, &self.allow) {
            if self.rejected.claim(ip) {
                eprintln!("rejected {ip}");
            }
            return forbidden().into();
        }
        req.into()
    }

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
