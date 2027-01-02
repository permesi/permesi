//! Ports for services that a test starts as a process or container of its own.
//!
//! A port that is found free and released again belongs to nobody until the service listens on it,
//! and again while the service is stopped. Another test, a container or an outgoing connection can
//! take it meanwhile. [`Held`] stays bound without listening for as long as the test needs the
//! port, so the system gives it to nobody else and connections are refused while no service runs.
//!
//! The service binds the same port next to it, because both sockets set `SO_REUSEADDR` and only
//! one of them listens. Axum, Go, Node and `PostgreSQL` set that option. It also lets in any other
//! program that asks for exactly this port; a listener inside the test process uses
//! [`crate::relay::OfflineRelay`], which keeps those out as well.

use std::{io, net::Ipv4Addr, sync::Arc};
use tokio::net::TcpSocket;

/// A port of 127.0.0.1 that stays reserved until the last clone is dropped.
#[derive(Debug, Clone)]
pub struct Held {
    number: u16,
    _socket: Arc<TcpSocket>,
}

impl Held {
    /// Reserve a port that nobody uses.
    ///
    /// # Errors
    /// Returns the operating system error if no port can be bound.
    pub fn reserve() -> io::Result<Self> {
        let socket = TcpSocket::new_v4()?;
        socket.set_reuseaddr(true)?;
        socket.bind((Ipv4Addr::LOCALHOST, 0).into())?;
        Ok(Self {
            number: socket.local_addr()?.port(),
            _socket: Arc::new(socket),
        })
    }

    /// The number the service has to listen on.
    #[must_use]
    pub const fn number(&self) -> u16 {
        self.number
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::ErrorKind,
        net::{TcpListener, TcpStream},
    };

    /// The service comes and goes twice, and its closed connections do not block the next start.
    #[test]
    fn held_port_outlives_the_service_that_listens_on_it() -> io::Result<()> {
        let held = Held::reserve()?;
        let address = (Ipv4Addr::LOCALHOST, held.number());
        let mut clients = Vec::new();
        for _ in 0..2 {
            assert!(
                TcpStream::connect(address)
                    .is_err_and(|error| error.kind() == ErrorKind::ConnectionRefused)
            );
            // What a program gets that does not set the option.
            let stranger = TcpSocket::new_v4()?;
            stranger.set_reuseaddr(false)?;
            assert!(
                stranger
                    .bind(address.into())
                    .is_err_and(|error| error.kind() == ErrorKind::AddrInUse)
            );
            let service = TcpListener::bind(address)?;
            clients.push(TcpStream::connect(address)?);
            drop(service.accept()?);
        }
        Ok(())
    }

    /// Asks for a port more often than the system has ports, which are 28,000 by default.
    #[test]
    fn held_port_is_never_given_to_another_socket() -> io::Result<()> {
        let held = Held::reserve()?;
        for _ in 0..40_000 {
            let other = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            assert_ne!(other.local_addr()?.port(), held.number());
        }
        Ok(())
    }
}
