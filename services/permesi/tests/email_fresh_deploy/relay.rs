//! The candidate's configured relay address, made available, silent or absent on demand.
//!
//! Flow Overview: the address chosen at launch stays fixed for the whole case. Forwarding
//! restores it by copying bytes to the owned Mailpit SMTP port, so Mailpit itself speaks
//! SMTP with the candidate and nothing is simulated. Holding accepts but never greets, to
//! keep an original job under a live lease. The caller can bind the hold listener
//! before enabling acceptance to exercise that ordering. Stopping drops the listener
//! and every connection it accepted, which is the outage.

use anyhow::{Context, Result, ensure};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
};

pub(super) struct Relay {
    accept: JoinHandle<()>,
    accepted: Arc<AtomicUsize>,
    address: SocketAddr,
}

impl Relay {
    /// Relays each accepted connection to the Mailpit SMTP port.
    pub(super) async fn forward(address: SocketAddr, mailpit: u16) -> Result<Self> {
        let listener = TcpListener::bind(address)
            .await
            .context("Cannot restore the original relay address")?;
        Self::serve(listener, Some(mailpit))
    }

    /// Starts accepting on a bound listener and leaves connections unanswered until stopped.
    pub(super) fn hold(listener: TcpListener) -> Result<Self> {
        Self::serve(listener, None)
    }

    /// Takes ownership of the listener and starts the accept task.
    fn serve(listener: TcpListener, upstream: Option<u16>) -> Result<Self> {
        let address = listener
            .local_addr()
            .context("Cannot read the relay address")?;
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&accepted);
        let accept = tokio::spawn(async move {
            // Dropping the set when this task is aborted closes every accepted connection.
            let mut connections = JoinSet::new();
            while let Ok((mut socket, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                connections.spawn(async move {
                    match upstream {
                        Some(port) => {
                            if let Ok(mut sink) =
                                TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await
                            {
                                let _ = copy_bidirectional(&mut socket, &mut sink).await;
                            }
                        }
                        None => std::future::pending::<()>().await,
                    }
                });
            }
        });
        Ok(Self {
            accept,
            accepted,
            address,
        })
    }

    /// Connections the candidate has opened since this relay was bound.
    pub(super) fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    /// Removes the endpoint and requires a refused connection afterwards.
    pub(super) async fn stop(mut self) -> Result<()> {
        self.accept.abort();
        let _ = (&mut self.accept).await;
        ensure!(
            TcpStream::connect(self.address).await.is_err(),
            "Relay endpoint still accepted a connection after it was stopped"
        );
        Ok(())
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.accept.abort();
    }
}
