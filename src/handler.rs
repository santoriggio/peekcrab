use std::collections::HashSet;
use std::io::IsTerminal;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use hudsucker::hyper::header::{self, HeaderMap};
use hudsucker::hyper::{Method, Request, Response, StatusCode};
use hudsucker::rustls::server::ClientHello;
use hudsucker::{Body, HttpContext, HttpHandler, RequestOrResponse};

use crate::allow::{self, RejectLog};
use crate::bypass::Bypass;
use crate::logline;
use crate::mask;
use crate::session::{self, Record, SessionLog};

/// A CONNECT host is intercepted unless `--bypass` names it.
pub fn intercepts_connect(host: &str, bypass: &Bypass) -> bool {
    !bypass.matches(host)
}

/// TLS is decrypted once CONNECT interception is on.
pub const fn intercepts_tls() -> bool {
    true
}

/// Same rule hudsucker uses before it upgrades a WebSocket.
pub fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    header_has_token(headers, header::CONNECTION, "upgrade")
        && header_has_token(headers, header::UPGRADE, "websocket")
}

fn header_has_token(headers: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
    headers.get_all(name).iter().any(|value| {
        value.as_bytes().split(|byte| *byte == b',').any(|part| {
            let part = trim_ascii(part);
            part.eq_ignore_ascii_case(token.as_bytes())
        })
    })
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map(|index| index + 1)
        .unwrap_or(start);
    &bytes[start..end]
}

#[derive(Clone)]
struct Pending {
    started: Instant,
    timestamp: String,
    client_ip: IpAddr,
    method: String,
    target: String,
    request_headers: Vec<session::HeaderPair>,
}

#[derive(Clone)]
pub struct Handler {
    allow: Arc<HashSet<IpAddr>>,
    bypass: Arc<Bypass>,
    rejected: RejectLog,
    pending: Option<Pending>,
    raw: bool,
    log: SessionLog,
}

impl Handler {
    pub fn new(
        allow: impl IntoIterator<Item = IpAddr>,
        bypass: Bypass,
        raw: bool,
        log: SessionLog,
    ) -> Self {
        Self {
            allow: Arc::new(allow.into_iter().collect()),
            bypass: Arc::new(bypass),
            rejected: RejectLog::default(),
            pending: None,
            raw,
            log,
        }
    }
}

fn emit(method: &str, target: &str, status: &str, code: Option<u16>, raw: bool) {
    let target = mask::maybe_mask_url(target, raw);
    println!(
        "{}",
        logline::render(
            method,
            &target,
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

fn connect_host(req: &Request<Body>) -> &str {
    req.uri().host().unwrap_or("")
}

fn connect_status(host: &str, bypass: &Bypass) -> &'static str {
    if bypass.matches(host) { "bypass" } else { "-" }
}

fn forbidden() -> Response<Body> {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .body(Body::empty())
        .expect("forbidden response")
}

impl Handler {
    fn record(
        &self,
        pending: &Pending,
        url: String,
        status: Option<u16>,
        response_headers: Vec<session::HeaderPair>,
        bypass: bool,
    ) {
        self.log.record(Record {
            timestamp: pending.timestamp.clone(),
            started: pending.started,
            client_ip: pending.client_ip.to_string(),
            method: pending.method.clone(),
            url,
            status,
            request_headers: pending.request_headers.clone(),
            response_headers,
            bypass,
        });
    }

    fn start_pending(&self, ctx: &HttpContext, req: &Request<Body>, target: String) -> Pending {
        Pending {
            started: Instant::now(),
            timestamp: session::now_timestamp(),
            client_ip: ctx.client_addr.ip(),
            method: req.method().to_string(),
            target,
            request_headers: session::collect_headers(req.headers(), self.raw),
        }
    }
}

impl HttpHandler for Handler {
    async fn handle_request(&mut self, ctx: &HttpContext, req: Request<Body>) -> RequestOrResponse {
        let ip = ctx.client_addr.ip();
        if !allow::is_allowed(ip, &self.allow) {
            if self.rejected.claim(ip) {
                eprintln!("rejected {ip}");
            }
            let pending = self.start_pending(ctx, &req, req.uri().to_string());
            self.record(
                &pending,
                pending.target.clone(),
                Some(403),
                Vec::new(),
                false,
            );
            return forbidden().into();
        }
        if req.method() == Method::CONNECT {
            let host = connect_host(&req);
            let target = connect_target(&req);
            emit(
                req.method().as_str(),
                &target,
                connect_status(host, &self.bypass),
                None,
                self.raw,
            );
            let pending = self.start_pending(ctx, &req, target);
            self.record(
                &pending,
                pending.target.clone(),
                Some(200),
                Vec::new(),
                self.bypass.matches(host),
            );
            return req.into();
        }
        if is_websocket_upgrade(req.headers()) {
            let target = req.uri().to_string();
            emit(req.method().as_str(), &target, "-", None, self.raw);
            let pending = self.start_pending(ctx, &req, target);
            self.record(&pending, pending.target.clone(), None, Vec::new(), false);
            return req.into();
        }
        self.pending = Some(self.start_pending(ctx, &req, req.uri().to_string()));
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
                self.raw,
            );
            let headers = session::collect_headers(res.headers(), self.raw);
            self.record(&pending, pending.target.clone(), Some(code), headers, false);
        }
        res
    }

    async fn handle_error(
        &mut self,
        _ctx: &HttpContext,
        err: hudsucker::hyper_util::client::legacy::Error,
    ) -> Response<Body> {
        if let Some(pending) = self.pending.take() {
            emit(&pending.method, &pending.target, "502", Some(502), self.raw);
            self.record(
                &pending,
                pending.target.clone(),
                Some(502),
                Vec::new(),
                false,
            );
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

    async fn should_intercept_connect(&mut self, _ctx: &HttpContext, req: &Request<Body>) -> bool {
        intercepts_connect(connect_host(req), &self.bypass)
    }

    async fn should_intercept_tls(
        &mut self,
        _ctx: &HttpContext,
        _client_hello: ClientHello<'_>,
    ) -> bool {
        intercepts_tls()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hudsucker::certificate_authority::{CertificateAuthority, RcgenAuthority};
    use hudsucker::rustls::crypto::aws_lc_rs;

    use crate::ca;

    #[test]
    fn intercepts_connect_unless_the_host_is_bypassed() {
        let bypass = Bypass::parse(["example.com", "*.example.com"]).expect("bypass");
        assert!(!intercepts_connect("example.com", &bypass));
        assert!(!intercepts_connect("www.example.com", &bypass));
        assert!(intercepts_connect("example.org", &bypass));
        assert!(intercepts_tls());
    }

    #[test]
    fn connect_status_is_bypass_only_for_a_matching_host() {
        let bypass = Bypass::parse(["example.com"]).expect("bypass");
        assert_eq!(connect_status("example.com", &bypass), "bypass");
        assert_eq!(connect_status("example.org", &bypass), "-");
    }

    #[test]
    fn connect_host_ignores_the_port() {
        let req = Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .body(Body::empty())
            .expect("request");
        assert_eq!(connect_host(&req), "example.com");
    }

    #[test]
    fn recognizes_a_websocket_upgrade() {
        let req = Request::builder()
            .uri("https://example.com/socket")
            .header(header::CONNECTION, "keep-alive, Upgrade")
            .header(header::UPGRADE, "websocket")
            .body(Body::empty())
            .expect("request");
        assert!(is_websocket_upgrade(req.headers()));
    }

    #[test]
    fn ignores_a_request_that_is_not_a_websocket_upgrade() {
        let req = Request::builder()
            .uri("https://example.com/")
            .header(header::CONNECTION, "keep-alive")
            .body(Body::empty())
            .expect("request");
        assert!(!is_websocket_upgrade(req.headers()));
    }

    #[tokio::test]
    async fn client_alpn_is_http1_only() {
        let dir = std::env::temp_dir().join(format!(
            "peekcrab-alpn-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let issuer = ca::load_or_create(&dir).expect("ca");
        let authority = RcgenAuthority::new(issuer, 1_000, aws_lc_rs::default_provider());
        let uri: hudsucker::hyper::Uri = "https://example.com".parse().expect("uri");
        let config = authority
            .gen_server_config(uri.authority().expect("authority"))
            .await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }
}
