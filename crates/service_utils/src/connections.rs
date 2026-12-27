//! How many connections a TCP listener keeps open, for everyone and for one peer.
//!
//! ## Flow Overview
//! 1. A new connection takes a place before its TLS handshake. Without a free one it is closed
//!    at once, which costs almost nothing.
//! 2. The connection keeps the place until it is closed. One on which nothing moves in either
//!    direction for [`Settings::idle`] is closed, so silence can't hold a place forever.
//!
//! An open connection costs memory and a file descriptor even when it does nothing, and running
//! out of either stops the whole process. One peer gets a thirty-second of the places, so that a
//! handful of addresses can't take them all. A trusted proxy
//! is exempt, because its connections carry everybody's requests. A peer is an IPv4 address or an
//! IPv6 `/48`.
//!
//! This does not stop somebody with very many addresses, and a peer that keeps sending HTTP/2
//! pings is not silent. A public deployment needs a proxy or load balancer in front for that.

use crate::work_limit::client_site;
use axum_server::accept::Accept;
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    time::{Instant, Sleep},
};
use tracing::warn;

/// Seconds between two log lines about refused connections, so that a flood can't fill the log.
const WARN_EVERY: Duration = Duration::from_mins(1);
/// One peer gets this part of all places.
const PEER_SHARE: usize = 32;

/// Decides which peers are trusted proxies and may use every place. It has no side effects.
type Trusted = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Settings {
    pub(crate) most: usize,
    pub(crate) idle: Duration,
}

#[derive(Debug, Default)]
struct Open {
    total: usize,
    peers: HashMap<IpAddr, usize>,
    warned: Option<Instant>,
}

/// An acceptor that gives `inner` only connections that got a place.
#[derive(Clone)]
pub struct Limited<Acc> {
    inner: Acc,
    settings: Settings,
    open: Arc<Mutex<Open>>,
    trusted: Trusted,
}

/// A taken place; dropping it, also on cancellation, gives it back.
#[derive(Debug)]
struct Place {
    open: Arc<Mutex<Open>>,
    peer: Option<IpAddr>,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        open.total = open.total.saturating_sub(1);
        if let Some(peer) = self.peer
            && let Some(count) = open.peers.get_mut(&peer)
        {
            *count -= 1;
            if *count == 0 {
                open.peers.remove(&peer);
            }
        }
    }
}

impl<Acc> Limited<Acc> {
    pub(crate) fn new(
        inner: Acc,
        settings: Settings,
        trusted: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            inner,
            settings,
            open: Arc::default(),
            trusted: Arc::new(trusted),
        }
    }

    fn admit(&self, address: IpAddr) -> Option<Place> {
        let address = address.to_canonical();
        let peer = (!(self.trusted)(address)).then(|| client_site(address));
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let own = peer.map_or(0, |peer| open.peers.get(&peer).copied().unwrap_or_default());
        if open.total >= self.settings.most || own >= (self.settings.most / PEER_SHARE).max(1) {
            if open.warned.is_none_or(|last| last.elapsed() >= WARN_EVERY) {
                open.warned = Some(Instant::now());
                warn!(
                    open = open.total,
                    "Refusing connections, the limit is reached"
                );
            }
            return None;
        }
        open.total += 1;
        if let Some(peer) = peer {
            *open.peers.entry(peer).or_default() += 1;
        }
        drop(open);
        Some(Place {
            open: Arc::clone(&self.open),
            peer,
        })
    }
}

impl<Acc, S> Accept<TcpStream, S> for Limited<Acc>
where
    Acc: Accept<TcpStream, S>,
    Acc::Future: Send + 'static,
{
    type Stream = Bounded<Acc::Stream>;
    type Service = Acc::Service;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let accepted = stream
            .peer_addr()
            .and_then(|peer| {
                self.admit(peer.ip())
                    .ok_or_else(|| io::Error::other("too many connections"))
            })
            .map(|place| (place, self.inner.accept(stream, service)));
        let idle = self.settings.idle;
        Box::pin(async move {
            let (place, accepted) = accepted?;
            let (stream, service) = accepted.await?;
            Ok((Bounded::new(stream, idle, place), service))
        })
    }
}

/// A stream that fails once nothing moved for its idle time, and holds a place until dropped.
#[derive(Debug)]
pub struct Bounded<S> {
    inner: S,
    idle: Duration,
    deadline: Pin<Box<Sleep>>,
    _place: Place,
}

impl<S> Bounded<S> {
    fn new(inner: S, idle: Duration, place: Place) -> Self {
        Self {
            inner,
            idle,
            deadline: Box::pin(tokio::time::sleep(idle)),
            _place: place,
        }
    }

    /// Restarts the idle time after progress, and ends the connection when it ran out.
    fn watch<T>(&mut self, cx: &mut Context<'_>, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if poll.is_ready() {
            self.deadline.as_mut().reset(Instant::now() + self.idle);
            return poll;
        }
        self.deadline
            .as_mut()
            .poll(cx)
            .map(|()| Err(io::ErrorKind::TimedOut.into()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Bounded<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_read(cx, buffer);
        self.watch(cx, poll)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Bounded<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buffer);
        self.watch(cx, poll)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write_vectored(cx, buffers);
        self.watch(cx, poll)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    /// Flushing nothing succeeds at once, so success here is no progress and restarts nothing.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.watch(cx, poll)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Context as _, Result};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn limited(most: usize) -> Limited<()> {
        let idle = Duration::from_secs(70);
        let proxy = |ip: IpAddr| ip == IpAddr::from([10, 0, 0, 1]);
        Limited::new((), Settings { most, idle }, proxy)
    }

    #[test]
    fn connections_are_limited_for_everyone_and_for_one_peer() -> Result<()> {
        let limit = limited(64);
        let admit = |ip: &str| -> Result<Option<Place>> { Ok(limit.admit(ip.parse()?)) };
        // Two each. A mapped address and an IPv6 /48 are one peer.
        let first = [admit("192.0.2.1")?, admit("::ffff:192.0.2.1")?];
        assert!(first.iter().all(Option::is_some));
        assert!(admit("192.0.2.1")?.is_none());
        let site = [admit("2001:db8:1:1::1")?, admit("2001:db8:1:2::1")?];
        assert!(site.iter().all(Option::is_some));
        assert!(admit("2001:db8:1:3::1")?.is_none());
        // The proxy may take all that is left, and then nobody gets in.
        let proxied = (0..60)
            .map(|_| admit("10.0.0.1"))
            .collect::<Result<Vec<_>>>()?;
        assert!(proxied.iter().all(Option::is_some));
        assert!(admit("10.0.0.1")?.is_none());
        assert!(admit("198.51.100.1")?.is_none());
        // Closed connections give their places back, and forgotten peers leave nothing behind.
        drop((first, site, proxied));
        let open = limit.open.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!((open.total, open.peers.len()), (0, 0));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_connection_on_which_nothing_moves_times_out() -> Result<()> {
        let (mut client, server) = tokio::io::duplex(8);
        let place = limited(16)
            .admit(IpAddr::from([192, 0, 2, 1]))
            .context("a place")?;
        let mut stream = Bounded::new(server, Duration::from_secs(70), place);
        let mut byte = [0_u8; 1];
        for _ in 0..3 {
            let (sent, read) = tokio::join!(
                async {
                    tokio::time::sleep(Duration::from_mins(1)).await;
                    client.write_all(b"x").await
                },
                stream.read_exact(&mut byte)
            );
            sent?;
            read?;
        }
        let started = Instant::now();
        // Flushing in between is no sign of life.
        tokio::time::sleep(Duration::from_secs(30)).await;
        stream.flush().await?;
        let silent = stream.read(&mut byte).await;
        assert_eq!(
            silent.map_err(|err| err.kind()),
            Err(io::ErrorKind::TimedOut)
        );
        assert_eq!(started.elapsed(), Duration::from_secs(70));

        // Nor is a client that never reads the answer.
        let (_client, server) = tokio::io::duplex(8);
        let place = limited(16)
            .admit(IpAddr::from([192, 0, 2, 1]))
            .context("a place")?;
        let mut stream = Bounded::new(server, Duration::from_secs(70), place);
        let stuck = stream.write_all(&[0; 64]).await;
        assert_eq!(
            stuck.map_err(|err| err.kind()),
            Err(io::ErrorKind::TimedOut)
        );
        Ok(())
    }
}
