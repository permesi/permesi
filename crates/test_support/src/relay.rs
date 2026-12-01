//! Loopback SMTP fixtures keep a socket bound while the relay is offline. The candidate
//! sees real TCP refusals, concurrent suites cannot claim the port, and the same socket
//! becomes the SMTP listener when the scenario restores service.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
};
use tokio::net::{TcpListener, TcpSocket};

/// The configured endpoint refuses connections until the fixture enables its SMTP peer.
pub struct OfflineRelay(TcpSocket);

impl OfflineRelay {
    /// Reserve a loopback port before configuring the candidate.
    ///
    /// # Errors
    /// Returns the socket creation or bind error if reservation fails.
    pub fn reserve() -> io::Result<Self> {
        let socket = TcpSocket::new_v4()?;
        socket.bind((Ipv4Addr::LOCALHOST, 0).into())?;
        Ok(Self(socket))
    }

    /// Return the address the candidate uses for every submission.
    ///
    /// # Errors
    /// Returns the operating system error if the bound address cannot be queried.
    pub fn address(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    /// Enable the peer on the configured port without releasing it.
    ///
    /// # Errors
    /// Returns the operating system error if listening or registering with Tokio fails.
    pub fn listen(self) -> io::Result<TcpListener> {
        self.0.listen(128)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn outage_owns_port_until_same_endpoint_accepts() -> io::Result<()> {
        let relay = OfflineRelay::reserve()?;
        let address = relay.address()?;
        assert!(
            TcpStream::connect(address)
                .await
                .is_err_and(|error| error.kind() == ErrorKind::ConnectionRefused)
        );
        assert!(
            TcpListener::bind(address)
                .await
                .is_err_and(|error| error.kind() == ErrorKind::AddrInUse),
            "Another relay could bind the outage endpoint"
        );
        let listener = relay.listen()?;
        assert_eq!(listener.local_addr()?, address);
        let client = TcpStream::connect(address).await?;
        let (_, peer) = listener.accept().await?;
        assert_eq!(peer, client.local_addr()?);
        Ok(())
    }
}
