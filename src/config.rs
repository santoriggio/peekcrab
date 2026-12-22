use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::bypass;
use crate::cli::Cli;

const CONFIG_FILE: &str = "peekcrab.toml";
const DEFAULT_PORT: u16 = 8080;

/// Config lives next to the crate, not the process working directory.
pub fn project_config_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(CONFIG_FILE)
}

/// Values from `peekcrab.toml`. A missing key stays unset so CLI and defaults can fill it.
#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileConfig {
    port: Option<u16>,
    allow: Option<Vec<IpAddr>>,
    bypass: Option<Vec<String>>,
}

/// Effective listen settings after CLI, file, and defaults.
#[derive(Debug, PartialEq, Eq)]
pub struct Settings {
    pub port: u16,
    pub allow: Vec<IpAddr>,
    pub bypass: Vec<String>,
    pub loaded: bool,
}

/// Read `peekcrab.toml`. A missing file is `Ok(None)`.
pub(crate) fn load(path: &Path) -> Result<Option<FileConfig>, Error> {
    match fs::read_to_string(path) {
        Ok(text) => parse(&text).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::Read {
            path: path.to_path_buf(),
            source: error,
        }),
    }
}

fn parse(text: &str) -> Result<FileConfig, Error> {
    toml::from_str(text).map_err(Error::Parse)
}

/// CLI port replaces the file. CLI allow and bypass lists append to the file lists.
pub(crate) fn merge(cli: &Cli, file: Option<FileConfig>) -> Result<Settings, Error> {
    let loaded = file.is_some();
    let file = file.unwrap_or_default();
    let port = cli.port.or(file.port).unwrap_or(DEFAULT_PORT);
    let mut allow = file.allow.unwrap_or_default();
    allow.extend(cli.allow.iter().copied());
    let mut bypass = file.bypass.unwrap_or_default();
    bypass.extend(cli.bypass.iter().cloned());
    bypass::Bypass::parse(&bypass)?;
    Ok(Settings {
        port,
        allow,
        bypass,
        loaded,
    })
}

pub fn config_line(loaded: bool) -> &'static str {
    if loaded {
        "peekcrab config: loaded peekcrab.toml"
    } else {
        "peekcrab config: peekcrab.toml not found, using defaults"
    }
}

pub fn settings_line(settings: &Settings) -> String {
    format!(
        "peekcrab settings: port {}, allow {}, bypass {}",
        settings.port,
        format_list(settings.allow.iter().map(ToString::to_string)),
        format_list(settings.bypass.iter().cloned()),
    )
}

fn format_list(values: impl IntoIterator<Item = String>) -> String {
    let items: Vec<String> = values.into_iter().collect();
    format!("[{}]", items.join(", "))
}

#[derive(Debug)]
pub enum Error {
    Read { path: PathBuf, source: io::Error },
    Parse(toml::de::Error),
    Bypass(bypass::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read { path, source } => {
                write!(formatter, "could not read {}: {source}", path.display())
            }
            Self::Parse(error) => write!(formatter, "invalid peekcrab.toml: {error}"),
            Self::Bypass(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read { source, .. } => Some(source),
            Self::Parse(error) => Some(error),
            Self::Bypass(error) => Some(error),
        }
    }
}

impl From<bypass::Error> for Error {
    fn from(error: bypass::Error) -> Self {
        Self::Bypass(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("ip")
    }

    fn cli(port: Option<u16>, allow: &[&str], bypass: &[&str]) -> Cli {
        Cli {
            port,
            allow: allow.iter().map(|value| ip(value)).collect(),
            bypass: bypass.iter().map(|value| (*value).to_string()).collect(),
            raw: false,
        }
    }

    fn temp_path() -> PathBuf {
        let n = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("peekcrab-config-{}-{n}.toml", std::process::id()))
    }

    fn write_temp(contents: &str) -> PathBuf {
        let path = temp_path();
        fs::write(&path, contents).expect("write temp config");
        path
    }

    #[test]
    fn missing_file_is_not_an_error() {
        let path = temp_path();
        let _ = fs::remove_file(&path);
        assert_eq!(load(&path).expect("missing"), None);
    }

    #[test]
    fn empty_file_leaves_keys_unset() {
        let file = parse("").expect("empty");
        assert_eq!(file, FileConfig::default());
    }

    #[test]
    fn reads_port_allow_and_bypass() {
        let file = parse(
            r#"
port = 9090
allow = ["192.168.1.50"]
bypass = ["example.com", "*.example.com"]
"#,
        )
        .expect("parse");
        assert_eq!(file.port, Some(9090));
        assert_eq!(file.allow, Some(vec![ip("192.168.1.50")]));
        assert_eq!(
            file.bypass,
            Some(vec!["example.com".to_string(), "*.example.com".to_string()])
        );
    }

    #[test]
    fn omitted_cli_port_keeps_the_file_port() {
        let file = parse("port = 9090").expect("parse");
        let settings = merge(&cli(None, &[], &[]), Some(file)).expect("merge");
        assert_eq!(settings.port, 9090);
        assert!(settings.loaded);
    }

    #[test]
    fn cli_port_overrides_the_file() {
        let file = parse("port = 9090").expect("parse");
        let settings = merge(&cli(Some(7070), &[], &[]), Some(file)).expect("merge");
        assert_eq!(settings.port, 7070);
    }

    #[test]
    fn missing_file_and_flags_use_defaults() {
        let settings = merge(&cli(None, &[], &[]), None).expect("merge");
        assert_eq!(
            settings,
            Settings {
                port: 8080,
                allow: Vec::new(),
                bypass: Vec::new(),
                loaded: false,
            }
        );
    }

    #[test]
    fn cli_allow_and_bypass_append_to_the_file_lists() {
        let file = parse(
            r#"
allow = ["192.168.1.50"]
bypass = ["example.com"]
"#,
        )
        .expect("parse");
        let settings =
            merge(&cli(None, &["10.0.0.2"], &["pinned.example"]), Some(file)).expect("merge");
        assert_eq!(settings.allow, vec![ip("192.168.1.50"), ip("10.0.0.2")]);
        assert_eq!(
            settings.bypass,
            vec!["example.com".to_string(), "pinned.example".to_string()]
        );
    }

    #[test]
    fn rejects_invalid_toml() {
        assert!(matches!(parse("port = "), Err(Error::Parse(_))));
    }

    #[test]
    fn rejects_an_unknown_key() {
        let error = parse("verbose = true").expect_err("unknown");
        assert!(matches!(error, Error::Parse(_)));
        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn rejects_raw_in_the_file() {
        let error = parse("raw = true").expect_err("raw");
        assert!(matches!(error, Error::Parse(_)));
        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn rejects_a_port_that_is_not_an_integer() {
        assert!(matches!(parse("port = \"8080\""), Err(Error::Parse(_))));
    }

    #[test]
    fn rejects_a_port_outside_u16() {
        assert!(matches!(parse("port = 70000"), Err(Error::Parse(_))));
    }

    #[test]
    fn rejects_an_allow_value_that_is_not_an_ip() {
        assert!(matches!(parse("allow = [\"phone\"]"), Err(Error::Parse(_))));
    }

    #[test]
    fn rejects_an_invalid_bypass_pattern() {
        let file = parse("bypass = [\"*\"]").expect("parse");
        let error = merge(&cli(None, &[], &[]), Some(file)).expect_err("bypass");
        assert_eq!(error.to_string(), "invalid bypass host *");
    }

    #[test]
    fn example_file_parses() {
        let text = include_str!("../peekcrab.example.toml");
        parse(text).expect("example");
    }

    #[test]
    fn load_reads_a_written_file() {
        let path = write_temp("port = 9091\n");
        let file = load(&path).expect("load").expect("present");
        let _ = fs::remove_file(&path);
        assert_eq!(file.port, Some(9091));
    }

    #[test]
    fn formats_startup_lines() {
        assert_eq!(config_line(true), "peekcrab config: loaded peekcrab.toml");
        assert_eq!(
            config_line(false),
            "peekcrab config: peekcrab.toml not found, using defaults"
        );
        let settings = Settings {
            port: 9090,
            allow: vec![ip("192.168.1.50"), ip("10.0.0.2")],
            bypass: vec!["example.com".to_string()],
            loaded: true,
        };
        assert_eq!(
            settings_line(&settings),
            "peekcrab settings: port 9090, allow [192.168.1.50, 10.0.0.2], bypass [example.com]"
        );
    }

    #[test]
    fn project_config_path_is_under_the_crate_root() {
        assert_eq!(
            project_config_path(),
            Path::new(env!("CARGO_MANIFEST_DIR")).join("peekcrab.toml")
        );
    }
}
