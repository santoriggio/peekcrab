const MASK: &str = "***";

const EXACT_PARAMS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "code",
    "key",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "secret",
    "client_secret",
    "sig",
    "jwt",
];

const NAME_PARTS: &[&str] = &[
    "token",
    "secret",
    "password",
    "apikey",
    "api-key",
    "api_key",
    "session",
    "signature",
    "cookie",
    "auth",
];

/// Replace secrets in a URL, relative path, query, or fragment.
pub fn mask_url(url: &str) -> String {
    let with_userinfo = mask_userinfo(url);
    mask_query_and_fragment(&with_userinfo)
}

/// `--raw` leaves the original URL in place.
pub fn maybe_mask_url(url: &str, raw: bool) -> String {
    if raw { url.to_string() } else { mask_url(url) }
}

const EXACT_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "api-token",
];

/// Mask a header value. Secret headers become `***`. URL-like values are rewritten.
pub fn mask_header(name: &str, value: &str, raw: bool) -> String {
    if raw {
        return value.to_string();
    }
    if sensitive_header(name) {
        MASK.to_string()
    } else if looks_like_url(value) {
        mask_url(value)
    } else {
        value.to_string()
    }
}

/// Mask URL-like values inside a stderr or tracing line.
pub fn mask_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(stripped) = rest.strip_prefix("uri=") {
            out.push_str("uri=");
            let end = value_end(stripped);
            out.push_str(&mask_url(&stripped[..end]));
            rest = &stripped[end..];
            continue;
        }
        if rest.starts_with("https://") || rest.starts_with("http://") {
            let end = value_end(rest);
            out.push_str(&mask_url(&rest[..end]));
            rest = &rest[end..];
            continue;
        }
        let ch = rest.chars().next().expect("non-empty");
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    out
}

/// `--raw` leaves stderr text unchanged.
pub fn maybe_mask_text(text: &str, raw: bool) -> String {
    if raw {
        text.to_string()
    } else {
        mask_text(text)
    }
}

fn sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    EXACT_HEADERS.iter().any(|exact| lower == *exact) || contains_secret_part(&lower)
}

fn looks_like_url(value: &str) -> bool {
    value.contains("://") || value.starts_with('/') || value.contains('?') || value.contains('#')
}

fn value_end(text: &str) -> usize {
    text.find(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | ')' | ']' | '>' | ','))
        .unwrap_or(text.len())
}

fn mask_userinfo(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let rest_start = scheme_end + 3;
    let rest = &url[rest_start..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let Some(at) = authority.rfind('@') else {
        return url.to_string();
    };
    let mut masked = String::with_capacity(url.len());
    masked.push_str(&url[..rest_start]);
    masked.push_str(MASK);
    masked.push_str(&authority[at..]);
    masked.push_str(&rest[authority_end..]);
    masked
}

fn mask_query_and_fragment(url: &str) -> String {
    let hash = url.find('#');
    let query = url
        .find('?')
        .filter(|index| hash.map(|hash| *index < hash).unwrap_or(true));

    match (query, hash) {
        (None, None) => url.to_string(),
        (Some(query), None) => {
            format!("{}?{}", &url[..query], mask_pairs(&url[query + 1..]))
        }
        (None, Some(hash)) => {
            format!("{}#{}", &url[..hash], mask_fragment(&url[hash + 1..]))
        }
        (Some(query), Some(hash)) => format!(
            "{}?{}#{}",
            &url[..query],
            mask_pairs(&url[query + 1..hash]),
            mask_fragment(&url[hash + 1..])
        ),
    }
}

fn mask_fragment(fragment: &str) -> String {
    if let Some(query) = fragment.find('?') {
        format!(
            "{}?{}",
            &fragment[..query],
            mask_pairs(&fragment[query + 1..])
        )
    } else if fragment.contains('=') {
        mask_pairs(fragment)
    } else {
        fragment.to_string()
    }
}

fn mask_pairs(pairs: &str) -> String {
    pairs
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((name, _)) if sensitive_param(name) => format!("{name}={MASK}"),
            _ => pair.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn sensitive_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    EXACT_PARAMS.iter().any(|exact| lower == *exact) || contains_secret_part(&lower)
}

fn contains_secret_part(lower: &str) -> bool {
    NAME_PARTS.iter().any(|part| lower.contains(part))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_exact_and_substring_query_names() {
        assert_eq!(
            mask_url("https://example.com/v1?access_token=abc&ok=1"),
            "https://example.com/v1?access_token=***&ok=1"
        );
        assert_eq!(
            mask_url("https://example.com/?refresh_token=abc"),
            "https://example.com/?refresh_token=***"
        );
        assert_eq!(
            mask_url("https://example.com/?code=xyz&key=k&sig=s&jwt=j"),
            "https://example.com/?code=***&key=***&sig=***&jwt=***"
        );
        assert_eq!(
            mask_url("https://example.com/?session_id=abc&monkey=1"),
            "https://example.com/?session_id=***&monkey=1"
        );
        assert_eq!(
            mask_url("https://example.com/?design=keep"),
            "https://example.com/?design=keep"
        );
    }

    #[test]
    fn masks_relative_urls_and_fragments() {
        assert_eq!(mask_url("/cb?code=abc"), "/cb?code=***");
        assert_eq!(
            mask_url("https://example.com/cb#access_token=abc"),
            "https://example.com/cb#access_token=***"
        );
        assert_eq!(
            mask_url("https://example.com/#/cb?access_token=abc"),
            "https://example.com/#/cb?access_token=***"
        );
    }

    #[test]
    fn masks_userinfo() {
        assert_eq!(
            mask_url("https://user:pass@example.com/path"),
            "https://***@example.com/path"
        );
        assert_eq!(
            mask_url("https://token@example.com/"),
            "https://***@example.com/"
        );
    }

    #[test]
    fn leaves_plain_connect_targets_alone() {
        assert_eq!(mask_url("example.com:443"), "example.com:443");
    }

    #[test]
    fn raw_leaves_the_original_url() {
        let url = "https://example.com/?access_token=abc";
        assert_eq!(maybe_mask_url(url, true), url);
        assert_eq!(
            maybe_mask_url(url, false),
            "https://example.com/?access_token=***"
        );
    }

    #[test]
    fn masks_secret_headers_and_url_headers() {
        assert_eq!(mask_header("Authorization", "Bearer abc", false), "***");
        assert_eq!(mask_header("Cookie", "a=1", false), "***");
        assert_eq!(mask_header("Set-Cookie", "a=1", false), "***");
        assert_eq!(mask_header("X-Api-Key", "k", false), "***");
        assert_eq!(mask_header("X-Session-Id", "s", false), "***");
        assert_eq!(
            mask_header("Location", "/cb?code=abc", false),
            "/cb?code=***"
        );
        assert_eq!(
            mask_header("Referer", "https://example.com/#access_token=abc", false),
            "https://example.com/#access_token=***"
        );
        assert_eq!(mask_header("Accept", "text/html", false), "text/html");
        assert_eq!(
            mask_header("Authorization", "Bearer abc", true),
            "Bearer abc"
        );
    }

    #[test]
    fn masks_urls_inside_stderr_text() {
        assert_eq!(
            mask_text("uri=https://example.com/?token=secret client_addr=1.1.1.1"),
            "uri=https://example.com/?token=*** client_addr=1.1.1.1"
        );
        assert_eq!(
            mask_text("failed https://example.com/cb?code=xyz"),
            "failed https://example.com/cb?code=***"
        );
        assert_eq!(
            maybe_mask_text("uri=https://example.com/?token=secret", true),
            "uri=https://example.com/?token=secret"
        );
    }
}
