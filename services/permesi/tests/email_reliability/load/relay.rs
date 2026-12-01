//! Multi-session loopback SMTP sink that accepts mail for the load witness.
//!
//! Flow Overview: each served replica is configured with its own sink address, so
//! the connection and in-flight gauges of one sink are exactly that replica's
//! socket and send peaks. A sink only exists while the relay is "up"; an outage is
//! the same address left unbound, so the candidate sees real refused connections.
//! Accepted recipients and Message-IDs stay in memory for exact set comparison with
//! the outbox and are never printed.

use anyhow::{Context, Result, ensure};
use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::{TcpListener, TcpStream},
    sync::Barrier,
    task::{JoinHandle, JoinSet},
};

const FRAME_LIMIT: u64 = 8192;
const DATA_LIMIT: usize = 65_536;

/// Peak and total activity of one sink; every field is a count, never message data.
#[derive(Clone, Copy)]
pub(super) struct Counts {
    pub(super) connections: u64,
    pub(super) peak_open: u64,
    pub(super) peak_in_flight: u64,
    pub(super) messages: u64,
    pub(super) errors: u64,
}

#[derive(Default)]
struct Shared {
    open: AtomicU64,
    peak_open: AtomicU64,
    connections: AtomicU64,
    in_flight: AtomicU64,
    peak_in_flight: AtomicU64,
    errors: AtomicU64,
    accepted: Mutex<Vec<(String, String)>>,
}

/// Raises a gauge for the lifetime of the guard and records its high-water mark.
struct Gauge<'a>(&'a AtomicU64);

impl<'a> Gauge<'a> {
    fn enter(current: &'a AtomicU64, peak: &AtomicU64) -> Self {
        peak.fetch_max(current.fetch_add(1, Relaxed) + 1, Relaxed);
        Self(current)
    }
}

impl Drop for Gauge<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

/// Final activity of a sink that has been closed and fully released its address.
pub(super) struct Closed {
    pub(super) counts: Counts,
    pub(super) accepted: Vec<(String, String)>,
}

impl Closed {
    pub(super) fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "connections": self.counts.connections,
            "peak_open_sockets": self.counts.peak_open,
            "peak_in_flight_sends": self.counts.peak_in_flight,
            "messages_accepted": self.counts.messages,
            "errors": self.counts.errors,
        })
    }
}

pub(super) struct Sink {
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Sink {
    /// Binds the exact address a replica was configured with before it was restored.
    pub(super) async fn bind(
        address: SocketAddr,
        first_connection: Option<Arc<Barrier>>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(address)
            .await
            .context("Cannot bind the load relay address")?;
        let shared = Arc::new(Shared::default());
        let task = tokio::spawn(accept(listener, Arc::clone(&shared), first_connection));
        Ok(Self { shared, task })
    }

    /// Stops accepting, drops every open session and returns only after the address is free.
    pub(super) async fn close(mut self) -> Closed {
        self.task.abort();
        let _cancelled = (&mut self.task).await;
        Closed {
            counts: self.counts(),
            accepted: self.accepted(),
        }
    }

    fn counts(&self) -> Counts {
        Counts {
            connections: self.shared.connections.load(Relaxed),
            peak_open: self.shared.peak_open.load(Relaxed),
            peak_in_flight: self.shared.peak_in_flight.load(Relaxed),
            messages: u64::try_from(self.accepted().len()).unwrap_or(u64::MAX),
            errors: self.shared.errors.load(Relaxed),
        }
    }

    /// Recipient and Message-ID of every message acknowledged with a positive final reply.
    fn accepted(&self) -> Vec<(String, String)> {
        self.shared
            .accepted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for Sink {
    /// Aborting the accept loop drops its session set, so no socket outlives the sink.
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn accept(
    listener: TcpListener,
    shared: Arc<Shared>,
    mut first_connection: Option<Arc<Barrier>>,
) {
    let mut sessions = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((socket, _)) = accepted else {
                    shared.errors.fetch_add(1, Relaxed);
                    break;
                };
                let shared = Arc::clone(&shared);
                let barrier = first_connection.take();
                sessions.spawn(async move {
                    if session(socket, &shared, barrier).await.is_err() {
                        shared.errors.fetch_add(1, Relaxed);
                    }
                });
            }
            Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
        }
    }
}

/// Speaks just enough plain SMTP for lettre: one or many transactions per connection.
async fn session(
    socket: TcpStream,
    shared: &Shared,
    first_connection: Option<Arc<Barrier>>,
) -> Result<()> {
    shared.connections.fetch_add(1, Relaxed);
    let _open = Gauge::enter(&shared.open, &shared.peak_open);
    if let Some(barrier) = first_connection {
        barrier.wait().await;
    }
    let mut stream = BufReader::new(socket);
    reply(&mut stream, "220 fixture ESMTP").await?;
    let mut recipient = String::new();
    while let Some(command) = frame(&mut stream).await? {
        match command
            .get(..4)
            .unwrap_or_default()
            .to_ascii_uppercase()
            .as_str()
        {
            "EHLO" | "HELO" | "MAIL" | "RSET" | "NOOP" => reply(&mut stream, "250 OK").await?,
            "RCPT" => {
                recipient = command
                    .split_once('<')
                    .and_then(|(_, rest)| rest.split_once('>'))
                    .context("Malformed recipient command")?
                    .0
                    .to_owned();
                reply(&mut stream, "250 OK").await?;
            }
            "DATA" => {
                let _flight = Gauge::enter(&shared.in_flight, &shared.peak_in_flight);
                reply(&mut stream, "354 Send message").await?;
                let message_id = message_id(&mut stream).await?;
                shared
                    .accepted
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((recipient.clone(), message_id));
                reply(&mut stream, "250 Queued").await?;
            }
            "QUIT" => return reply(&mut stream, "221 Goodbye").await,
            _ => reply(&mut stream, "502 Unsupported").await?,
        }
    }
    Ok(())
}

async fn reply(stream: &mut BufReader<TcpStream>, text: &str) -> Result<()> {
    stream
        .get_mut()
        .write_all(format!("{text}\r\n").as_bytes())
        .await
        .context("SMTP reply failed")
}

/// Reads one DATA body, returning only its Message-ID header value.
async fn message_id(stream: &mut BufReader<TcpStream>) -> Result<String> {
    let (mut id, mut in_headers, mut size) = (None, true, 0);
    loop {
        let line = frame(stream)
            .await?
            .context("DATA ended before its terminator")?;
        if line == ".\r\n" {
            return id.context("DATA carried no Message-ID");
        }
        size += line.len();
        ensure!(size <= DATA_LIMIT, "Unexpected message size");
        if in_headers {
            in_headers = line != "\r\n";
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("Message-ID")
            {
                id = Some(value.trim().to_owned());
            }
        }
    }
}

/// Reads one CRLF-terminated frame; `None` is a clean close between frames.
async fn frame(stream: &mut BufReader<TcpStream>) -> Result<Option<String>> {
    let mut line = String::new();
    let read = stream
        .take(FRAME_LIMIT + 1)
        .read_line(&mut line)
        .await
        .context("SMTP connection broke at a protocol stage")?;
    if read == 0 {
        return Ok(None);
    }
    ensure!(line.ends_with("\r\n"), "Missing or oversized SMTP frame");
    Ok(Some(line))
}
