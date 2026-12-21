mod allow;
mod ca;
mod cli;
mod handler;
mod logline;
mod trace;

use std::net::SocketAddr;
use std::process::ExitCode;

use clap::Parser;
use hudsucker::Proxy;
use hudsucker::certificate_authority::RcgenAuthority;
use hudsucker::rustls::crypto::aws_lc_rs;
use tokio::net::TcpListener;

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

    let address = SocketAddr::from(([127, 0, 0, 1], cli.port));
    let listener = TcpListener::bind(address)
        .await
        .map_err(|source| Error::Bind {
            port: cli.port,
            source,
        })?;
    println!("peekcrab listening on 127.0.0.1:{}", cli.port);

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
    Bind { port: u16, source: std::io::Error },
    Proxy(hudsucker::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ca(error) => write!(formatter, "{error}"),
            Self::Bind { port, source } => {
                write!(formatter, "bind 127.0.0.1:{port}: {source}")
            }
            Self::Proxy(error) => write!(formatter, "proxy: {error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ca(error) => Some(error),
            Self::Bind { source, .. } => Some(source),
            Self::Proxy(error) => Some(error),
        }
    }
}

impl From<ca::Error> for Error {
    fn from(error: ca::Error) -> Self {
        Self::Ca(error)
    }
}

impl From<hudsucker::Error> for Error {
    fn from(error: hudsucker::Error) -> Self {
        Self::Proxy(error)
    }
}
