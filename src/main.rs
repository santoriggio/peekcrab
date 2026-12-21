mod allow;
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
    let issuer = ca::load_or_create(std::path::Path::new("ca"))?;
    let authority = RcgenAuthority::new(issuer, 1_000, aws_lc_rs::default_provider());

    let listener = listen::bind_listener(cli.port).await?;
    println!("{}", listen::startup_line(cli.port, listen::lan_ip()));

    let proxy = Proxy::builder()
        .with_listener(listener)
        .with_ca(authority)
        .with_rustls_connector(aws_lc_rs::default_provider())
        .with_http_handler(handler::Handler::new(cli.allow))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .build()?;
    proxy.start().await?;
    Ok(())
}

#[derive(Debug)]
enum Error {
    Ca(ca::Error),
    Listen(listen::BindError),
    Proxy(hudsucker::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ca(error) => write!(formatter, "{error}"),
            Self::Listen(error) => write!(formatter, "{error}"),
            Self::Proxy(error) => write!(formatter, "proxy: {error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ca(error) => Some(error),
            Self::Listen(error) => Some(error),
            Self::Proxy(error) => Some(error),
        }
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
