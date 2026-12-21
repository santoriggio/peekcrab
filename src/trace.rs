use tracing_subscriber::EnvFilter;

/// Fallback when `RUST_LOG` is unset or invalid. Errors only, so tunnel
/// failures show up without the proxy's internal debug noise.
pub const fn default_log_filter() -> &'static str {
    "error"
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
    fn defaults_to_errors_only() {
        assert_eq!(default_log_filter(), "error");
    }
}
