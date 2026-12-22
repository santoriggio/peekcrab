mod allow;
mod bypass;
mod ca;
mod cli;
mod config;
mod handler;
mod listen;
mod logline;
mod mask;
mod session;
mod trace;

use std::process::ExitCode;

use clap::Parser;
use hudsucker::Proxy;
use hudsucker::certificate_authority::RcgenAuthority;
use hudsucker::rustls::crypto::aws_lc_rs;
#[tokio::main]
async fn main() -> ExitCode {
    if let Err(error) = run().await {
        eprintln!("error: {error}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

async fn run() -> Result<(), Error> {
    let cli = cli::Cli::parse();
    trace::init(cli.raw);
    let file = config::load(&config::project_config_path())?;
    let settings = config::merge(&cli, file)?;
    let bypass = bypass::Bypass::parse(&settings.bypass)?;
    let issuer = ca::load_or_create(&ca::project_ca_dir())?;
    let authority = RcgenAuthority::new(issuer, 1_000, aws_lc_rs::default_provider());
    let log = session::SessionLog::open(&session::project_logs_dir(), cli.raw)?;

    let listener = listen::bind_listener(settings.port).await?;
    println!("{}", config::config_line(settings.loaded));
    println!("{}", config::settings_line(&settings));
    println!("{}", listen::startup_line(settings.port, listen::lan_ip()));
    println!("peekcrab log: {}", log.path().display());
    if cli.raw {
        println!("peekcrab warning: --raw disables secret masking");
    }

    let proxy = Proxy::builder()
        .with_listener(listener)
        .with_ca(authority)
        .with_rustls_connector(aws_lc_rs::default_provider())
        .with_http_handler(handler::Handler::new(
            settings.allow,
            bypass,
            cli.raw,
            log.clone(),
        ))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .build()?;
    let started = proxy.start().await;
    log.shutdown();
    started?;
    Ok(())
}

#[derive(Debug)]
enum Error {
    Bypass(bypass::Error),
    Ca(ca::Error),
    Config(config::Error),
    Listen(listen::BindError),
    Proxy(hudsucker::Error),
    Session(session::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bypass(error) => write!(formatter, "{error}"),
            Self::Ca(error) => write!(formatter, "{error}"),
            Self::Config(error) => write!(formatter, "{error}"),
            Self::Listen(error) => write!(formatter, "{error}"),
            Self::Proxy(error) => write!(formatter, "proxy: {error}"),
            Self::Session(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bypass(error) => Some(error),
            Self::Ca(error) => Some(error),
            Self::Config(error) => Some(error),
            Self::Listen(error) => Some(error),
            Self::Proxy(error) => Some(error),
            Self::Session(error) => Some(error),
        }
    }
}

impl From<bypass::Error> for Error {
    fn from(error: bypass::Error) -> Self {
        Self::Bypass(error)
    }
}

impl From<ca::Error> for Error {
    fn from(error: ca::Error) -> Self {
        Self::Ca(error)
    }
}

impl From<config::Error> for Error {
    fn from(error: config::Error) -> Self {
        Self::Config(error)
    }
}

impl From<listen::BindError> for Error {
    fn from(error: listen::BindError) -> Self {
        Self::Listen(error)
    }
}

impl From<hudsucker::Error> for Error {
    fn from(error: hudsucker::Error) -> Self {
        Self::Proxy(error)
    }
}

impl From<session::Error> for Error {
    fn from(error: session::Error) -> Self {
        Self::Session(error)
    }
}
