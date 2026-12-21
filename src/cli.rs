use clap::Parser;

#[derive(Debug, Parser, PartialEq, Eq)]
#[command(name = "peekcrab")]
pub struct Cli {
    /// TCP port to listen on.
    #[arg(short, long, default_value_t = 8080)]
    pub port: u16,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_port_8080() {
        let cli = Cli::try_parse_from(["peekcrab"]).expect("parse");
        assert_eq!(cli.port, 8080);
    }

    #[test]
    fn accepts_short_and_long_port() {
        let short = Cli::try_parse_from(["peekcrab", "-p", "9090"]).expect("short");
        let long = Cli::try_parse_from(["peekcrab", "--port", "9091"]).expect("long");
        assert_eq!(short.port, 9090);
        assert_eq!(long.port, 9091);
    }

    #[test]
    fn rejects_a_port_that_is_not_a_number() {
        assert!(Cli::try_parse_from(["peekcrab", "--port", "nope"]).is_err());
    }
}
