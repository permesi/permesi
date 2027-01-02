//! Loopback SMTP fixtures keep a socket bound while the relay is offline. The candidate
//! sees real TCP refusals, and concurrent suites cannot claim the port. Each listener is a
//! second socket on the same port, so the relay can come and go as often as the scenario
//! needs. Both sockets set `SO_REUSEPORT` and neither sets `SO_REUSEADDR`: that keeps out
//! every other program, also one that asks for exactly this port.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
};
use tokio::net::{TcpListener, TcpSocket};

/// The configured endpoint refuses connections whenever the fixture has no listener on it.
pub struct OfflineRelay(TcpSocket);

impl OfflineRelay {
    /// Reserve a loopback port before configuring the candidate.
    ///
    /// # Errors
    /// Returns the socket creation or bind error if reservation fails.
    pub fn reserve() -> io::Result<Self> {
        Ok(Self(shared_socket((Ipv4Addr::LOCALHOST, 0).into())?))
    }

    /// Return the address the candidate uses for every submission.
    ///
    /// # Errors
    /// Returns the operating system error if the bound address cannot be queried.
    pub fn address(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    /// Enable the peer on the configured port. Dropping the listener is the next outage.
    ///
    /// # Errors
    /// Returns the operating system error if listening or registering with Tokio fails.
    pub fn listen(&self) -> io::Result<TcpListener> {
        shared_socket(self.address()?)?.listen(128)
    }
}

/// Bind a socket that shares its port only with others of this function.
fn shared_socket(address: SocketAddr) -> io::Result<TcpSocket> {
    let socket = TcpSocket::new_v4()?;
    socket.set_reuseport(true)?;
    socket.bind(address)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use tokio::net::TcpStream;

    /// Nobody gets in while the relay is up or down, also after connections it closed first.
    #[tokio::test]
    async fn relay_owns_its_port_through_repeated_outages() -> io::Result<()> {
        let relay = OfflineRelay::reserve()?;
        let address = relay.address()?;
        let mut clients = Vec::new();
        for _ in 0..3 {
            assert!(
                TcpStream::connect(address)
                    .await
                    .is_err_and(|error| error.kind() == ErrorKind::ConnectionRefused)
            );
            assert_taken(address).await;
            let listener = relay.listen()?;
            assert_eq!(listener.local_addr()?, address);
            assert_taken(address).await;
            let client = TcpStream::connect(address).await?;
            let (_, peer) = listener.accept().await?;
            assert_eq!(peer, client.local_addr()?);
            clients.push(client);
        }
        Ok(())
    }

    /// Two relays of parallel tests never share a port, although each one could share its own.
    #[tokio::test]
    async fn relays_reserve_different_ports() -> io::Result<()> {
        let relays = (0..500)
            .map(|_| OfflineRelay::reserve())
            .collect::<io::Result<Vec<_>>>()?;
        let ports = relays
            .iter()
            .map(|relay| Ok(relay.address()?.port()))
            .collect::<io::Result<std::collections::HashSet<_>>>()?;
        assert_eq!(ports.len(), relays.len());
        Ok(())
    }

    async fn assert_taken(address: SocketAddr) {
        assert!(
            TcpListener::bind(address)
                .await
                .is_err_and(|error| error.kind() == ErrorKind::AddrInUse),
            "Another relay could bind the outage endpoint"
        );
    }
}
