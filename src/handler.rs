use std::collections::HashSet;
use std::io::IsTerminal;
use std::net::IpAddr;
use std::sync::Arc;

use hudsucker::hyper::{Method, Request, Response, StatusCode};
use hudsucker::rustls::server::ClientHello;
use hudsucker::{Body, HttpContext, HttpHandler, RequestOrResponse};

use crate::allow::{self, RejectLog};
use crate::logline;

/// Phase 1 tunnels the bytes. Returning false keeps TLS decryption off.
pub const fn decrypts() -> bool {
    false
}

#[derive(Clone)]
struct Pending {
    method: String,
    target: String,
}

#[derive(Clone)]
pub struct Handler {
    allow: Arc<HashSet<IpAddr>>,
    rejected: RejectLog,
    pending: Option<Pending>,
}

impl Handler {
    pub fn new(allow: impl IntoIterator<Item = IpAddr>) -> Self {
        Self {
            allow: Arc::new(allow.into_iter().collect()),
            rejected: RejectLog::default(),
            pending: None,
        }
    }
}

fn emit(method: &str, target: &str, status: &str, code: Option<u16>) {
    println!(
        "{}",
        logline::render(
            method,
            target,
            status,
            code,
            std::io::stdout().is_terminal(),
        )
    );
}

fn connect_target(req: &Request<Body>) -> String {
    req.uri()
        .authority()
        .map(ToString::to_string)
        .unwrap_or_else(|| req.uri().to_string())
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
        if req.method() == Method::CONNECT {
            emit(req.method().as_str(), &connect_target(&req), "-", None);
            return req.into();
        }
        self.pending = Some(Pending {
            method: req.method().to_string(),
            target: req.uri().to_string(),
        });
        req.into()
    }

    async fn handle_response(&mut self, _ctx: &HttpContext, res: Response<Body>) -> Response<Body> {
        if let Some(pending) = self.pending.take() {
            let code = res.status().as_u16();
            emit(
                &pending.method,
                &pending.target,
                &code.to_string(),
                Some(code),
            );
        }
        res
    }

    async fn handle_error(
        &mut self,
        _ctx: &HttpContext,
        err: hudsucker::hyper_util::client::legacy::Error,
    ) -> Response<Body> {
        if let Some(pending) = self.pending.take() {
            emit(&pending.method, &pending.target, "502", Some(502));
        }
        tracing::error!(
            error = &err as &dyn std::error::Error,
            "failed to forward request"
        );
        Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .body(Body::empty())
            .expect("bad gateway response")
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
