/// `METHOD | URL | status`, with the status colored only when asked.
pub fn render(
    method: &str,
    target: &str,
    status: &str,
    code: Option<u16>,
    colorize: bool,
) -> String {
    let shown = match code {
        Some(code) if colorize => paint(status, color_for_status(code)),
        _ => status.to_string(),
    };
    format!("{method} | {target} | {shown}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusColor {
    Green,
    Cyan,
    Yellow,
    Red,
    Plain,
}

pub fn color_for_status(status: u16) -> StatusColor {
    match status {
        200..=299 => StatusColor::Green,
        300..=399 => StatusColor::Cyan,
        400..=499 => StatusColor::Yellow,
        500..=599 => StatusColor::Red,
        _ => StatusColor::Plain,
    }
}

fn paint(status: &str, color: StatusColor) -> String {
    let code = match color {
        StatusColor::Green => "32",
        StatusColor::Cyan => "36",
        StatusColor::Yellow => "33",
        StatusColor::Red => "31",
        StatusColor::Plain => return status.to_string(),
    };
    format!("\x1b[{code}m{status}\x1b[0m")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_method_target_and_status() {
        assert_eq!(
            render("GET", "http://example.com/", "200", Some(200), false),
            "GET | http://example.com/ | 200"
        );
        assert_eq!(
            render("CONNECT", "example.com:443", "-", None, true),
            "CONNECT | example.com:443 | -"
        );
        assert_eq!(
            render("CONNECT", "example.com:443", "bypass", None, true),
            "CONNECT | example.com:443 | bypass"
        );
    }

    #[test]
    fn colors_by_status_class() {
        assert_eq!(color_for_status(204), StatusColor::Green);
        assert_eq!(color_for_status(302), StatusColor::Cyan);
        assert_eq!(color_for_status(404), StatusColor::Yellow);
        assert_eq!(color_for_status(502), StatusColor::Red);
        assert_eq!(color_for_status(101), StatusColor::Plain);
    }

    #[test]
    fn paints_the_status_when_color_is_requested() {
        assert_eq!(
            render("GET", "http://example.com/", "200", Some(200), true),
            "GET | http://example.com/ | \u{1b}[32m200\u{1b}[0m"
        );
        assert_eq!(
            render("GET", "http://example.com/", "404", Some(404), true),
            "GET | http://example.com/ | \u{1b}[33m404\u{1b}[0m"
        );
    }
}
