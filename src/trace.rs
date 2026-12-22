use tracing_subscriber::EnvFilter;

/// Fallback when `RUST_LOG` is unset or invalid. hudsucker stays at info so a
/// TLS handshake error still carries the CONNECT span, including host:port.
pub const fn default_log_filter() -> &'static str {
    "error,hudsucker=info"
}

pub fn init() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_log_filter()));
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_errors_and_hudsucker_info() {
        assert_eq!(default_log_filter(), "error,hudsucker=info");
    }
}
