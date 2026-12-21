use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::net::TcpListener;

/// Bind the proxy on every IPv4 interface.
///
/// On macOS a `0.0.0.0` bind can succeed while another process already holds
/// `127.0.0.1` on the same port, and loopback traffic then never reaches the
/// wildcard socket. Probe loopback first, drop that socket, then keep the
/// wildcard listener.
pub async fn bind_listener(port: u16) -> Result<TcpListener, BindError> {
    match TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await {
        Ok(probe) => drop(probe),
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
            return Err(BindError::InUse(port));
        }
        Err(error) => return Err(BindError::Io(error)),
    }

    match TcpListener::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))).await {
        Ok(listener) => Ok(listener),
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => Err(BindError::InUse(port)),
        Err(error) => Err(BindError::Io(error)),
    }
}

/// Source address of the default route. UDP connect does not send a packet.
pub fn lan_ip() -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(1, 1, 1, 1), 80)).ok()?;
    socket.local_addr().ok().map(|address| address.ip())
}

pub fn startup_line(port: u16, lan: Option<IpAddr>) -> String {
    match lan {
        Some(ip) => format!("peekcrab listening on 0.0.0.0:{port} (LAN {ip}:{port})"),
        None => format!("peekcrab listening on 0.0.0.0:{port} (LAN address unavailable)"),
    }
}

#[derive(Debug)]
pub enum BindError {
    InUse(u16),
    Io(io::Error),
}

impl std::fmt::Display for BindError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InUse(port) => write!(formatter, "port {port} is already in use"),
            Self::Io(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for BindError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::InUse(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_the_startup_line() {
        let ip = "192.168.1.20".parse().expect("ip");
        assert_eq!(
            startup_line(8080, Some(ip)),
            "peekcrab listening on 0.0.0.0:8080 (LAN 192.168.1.20:8080)"
        );
        assert_eq!(
            startup_line(8080, None),
            "peekcrab listening on 0.0.0.0:8080 (LAN address unavailable)"
        );
    }

    #[tokio::test]
    async fn rejects_when_loopback_is_held() {
        let holder = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("hold loopback");
        let port = holder.local_addr().expect("port").port();
        let error = bind_listener(port).await.expect_err("busy");
        assert_eq!(error.to_string(), format!("port {port} is already in use"));
    }

    #[tokio::test]
    async fn rejects_when_wildcard_is_held() {
        let holder = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))
            .await
            .expect("hold wildcard");
        let port = holder.local_addr().expect("port").port();
        let error = bind_listener(port).await.expect_err("busy");
        assert_eq!(error.to_string(), format!("port {port} is already in use"));
    }
}
