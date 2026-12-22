use std::net::IpAddr;

use clap::Parser;

#[derive(Debug, Parser, PartialEq, Eq)]
#[command(name = "peekcrab")]
pub struct Cli {
    /// TCP port to listen on. Defaults to 8080 when omitted.
    #[arg(short, long)]
    pub port: Option<u16>,
    /// Client IP allowed to use the proxy. Repeat for more than one client.
    #[arg(long, value_name = "IP")]
    pub allow: Vec<IpAddr>,
    /// Host to tunnel without decrypting. Repeat for more than one host.
    /// `*.example.com` matches subdomains, not the apex.
    #[arg(long, value_name = "HOST")]
    pub bypass: Vec<String>,
    /// Write secrets to the terminal and the session log. CLI only.
    #[arg(long)]
    pub raw: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaves_port_unset_when_omitted() {
        let cli = Cli::try_parse_from(["peekcrab"]).expect("parse");
        assert_eq!(cli.port, None);
    }

    #[test]
    fn accepts_short_and_long_port() {
        let short = Cli::try_parse_from(["peekcrab", "-p", "9090"]).expect("short");
        let long = Cli::try_parse_from(["peekcrab", "--port", "9091"]).expect("long");
        assert_eq!(short.port, Some(9090));
        assert_eq!(long.port, Some(9091));
    }

    #[test]
    fn rejects_a_port_that_is_not_a_number() {
        assert!(Cli::try_parse_from(["peekcrab", "--port", "nope"]).is_err());
    }

    #[test]
    fn collects_repeated_allow_flags() {
        let cli =
            Cli::try_parse_from(["peekcrab", "--allow", "10.0.0.2", "--allow", "192.168.1.9"])
                .expect("parse");
        assert_eq!(
            cli.allow,
            vec![
                "10.0.0.2".parse::<IpAddr>().expect("ip"),
                "192.168.1.9".parse::<IpAddr>().expect("ip"),
            ]
        );
    }

    #[test]
    fn rejects_an_allow_value_that_is_not_an_ip() {
        assert!(Cli::try_parse_from(["peekcrab", "--allow", "phone"]).is_err());
    }

    #[test]
    fn collects_repeated_bypass_flags() {
        let cli = Cli::try_parse_from([
            "peekcrab",
            "--bypass",
            "example.com",
            "--bypass",
            "*.example.com",
        ])
        .expect("parse");
        assert_eq!(cli.bypass, vec!["example.com", "*.example.com"]);
    }

    #[test]
    fn raw_is_off_when_omitted() {
        let cli = Cli::try_parse_from(["peekcrab"]).expect("parse");
        assert!(!cli.raw);
    }

    #[test]
    fn accepts_raw_flag() {
        let cli = Cli::try_parse_from(["peekcrab", "--raw"]).expect("parse");
        assert!(cli.raw);
    }
}
