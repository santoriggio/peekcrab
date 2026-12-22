/// Hosts that are tunneled without TLS decryption.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bypass {
    patterns: Vec<Pattern>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Pattern {
    Exact(String),
    Suffix(String),
}

impl Bypass {
    pub fn parse(patterns: impl IntoIterator<Item = impl AsRef<str>>) -> Result<Self, Error> {
        let mut parsed = Vec::new();
        for pattern in patterns {
            parsed.push(Pattern::parse(pattern.as_ref())?);
        }
        Ok(Self { patterns: parsed })
    }

    /// `host` is the CONNECT hostname, without a port.
    pub fn matches(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        self.patterns.iter().any(|pattern| pattern.matches(&host))
    }
}

impl Pattern {
    fn parse(raw: &str) -> Result<Self, Error> {
        let pattern = raw.trim();
        if pattern.is_empty() || pattern == "*" {
            return Err(Error::Invalid(raw.to_string()));
        }
        let lower = pattern.to_ascii_lowercase();
        if let Some(suffix) = lower.strip_prefix("*.") {
            if suffix.is_empty() || suffix.contains('*') || suffix.starts_with('.') {
                return Err(Error::Invalid(raw.to_string()));
            }
            return Ok(Self::Suffix(suffix.to_string()));
        }
        if lower.contains('*') {
            return Err(Error::Invalid(raw.to_string()));
        }
        Ok(Self::Exact(lower))
    }

    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Exact(name) => host == name,
            Self::Suffix(suffix) => host
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Invalid(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(pattern) => write!(formatter, "invalid --bypass host {pattern}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    fn bypass(patterns: &[&str]) -> Bypass {
        Bypass::parse(patterns.iter().copied()).expect("patterns")
    }

    #[test]
    fn matches_an_exact_host_case_insensitively() {
        let rules = bypass(&["Example.COM"]);
        assert!(rules.matches("example.com"));
        assert!(rules.matches("EXAMPLE.com"));
        assert!(!rules.matches("www.example.com"));
    }

    #[test]
    fn wildcard_matches_subdomains_but_not_the_apex() {
        let rules = bypass(&["*.example.com"]);
        assert!(rules.matches("www.example.com"));
        assert!(rules.matches("a.b.example.com"));
        assert!(rules.matches("WWW.Example.COM"));
        assert!(!rules.matches("example.com"));
        assert!(!rules.matches("example.org"));
        assert!(!rules.matches("notexample.com"));
    }

    #[test]
    fn rejects_invalid_patterns() {
        for pattern in [
            "",
            "*",
            "*.",
            "*example.com",
            "*.*.example.com",
            "foo.*.com",
        ] {
            let error = Bypass::parse([pattern]).expect_err(pattern);
            assert_eq!(error, Error::Invalid(pattern.to_string()));
        }
    }
}
