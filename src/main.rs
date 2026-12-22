mod allow;
mod bypass;
mod ca;
mod cli;
mod handler;
mod listen;
mod logline;
mod trace;

use std::process::ExitCode;

use clap::Parser;
use hudsucker::Proxy;
use hudsucker::certificate_authority::RcgenAuthority;
use hudsucker::rustls::crypto::aws_lc_rs;
#[tokio::main]
async fn main() -> ExitCode {
    trace::init();
    if let Err(error) = run().await {
        eprintln!("error: {error}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

async fn run() -> Result<(), Error> {
    let cli = cli::Cli::parse();
    let port = cli.port.unwrap_or(8080);
    let bypass = bypass::Bypass::parse(&cli.bypass)?;
    let issuer = ca::load_or_create(&ca::project_ca_dir())?;
    let authority = RcgenAuthority::new(issuer, 1_000, aws_lc_rs::default_provider());

    let listener = listen::bind_listener(port).await?;
    println!("{}", listen::startup_line(port, listen::lan_ip()));

    let proxy = Proxy::builder()
        .with_listener(listener)
        .with_ca(authority)
        .with_rustls_connector(aws_lc_rs::default_provider())
        .with_http_handler(handler::Handler::new(cli.allow, bypass))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .build()?;
    proxy.start().await?;
    Ok(())
}

#[derive(Debug)]
enum Error {
    Bypass(bypass::Error),
    Ca(ca::Error),
    Listen(listen::BindError),
    Proxy(hudsucker::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bypass(error) => write!(formatter, "{error}"),
            Self::Ca(error) => write!(formatter, "{error}"),
            Self::Listen(error) => write!(formatter, "{error}"),
            Self::Proxy(error) => write!(formatter, "proxy: {error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bypass(error) => Some(error),
            Self::Ca(error) => Some(error),
            Self::Listen(error) => Some(error),
            Self::Proxy(error) => Some(error),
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
