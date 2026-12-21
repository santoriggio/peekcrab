use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

/// Loopback is always allowed. Other clients must be named with `--allow`.
pub fn is_allowed(ip: IpAddr, allow: &HashSet<IpAddr>) -> bool {
    ip.is_loopback() || allow.contains(&ip)
}

/// Remembers rejected addresses so each one is printed once.
#[derive(Clone, Default)]
pub struct RejectLog {
    seen: Arc<Mutex<HashSet<IpAddr>>>,
}

impl RejectLog {
    /// Returns true the first time `ip` is rejected.
    pub fn claim(&self, ip: IpAddr) -> bool {
        self.seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("ip")
    }

    #[test]
    fn allows_loopback_and_named_clients() {
        let allow = HashSet::from([ip("10.0.0.8")]);
        assert!(is_allowed(ip("127.0.0.1"), &allow));
        assert!(is_allowed(ip("::1"), &allow));
        assert!(is_allowed(ip("10.0.0.8"), &allow));
        assert!(!is_allowed(ip("192.168.1.20"), &allow));
    }

    #[test]
    fn claims_each_rejected_address_once() {
        let log = RejectLog::default();
        let first = ip("203.0.113.5");
        let second = ip("203.0.113.6");
        assert!(log.claim(first));
        assert!(!log.claim(first));
        assert!(log.claim(second));
    }
}
