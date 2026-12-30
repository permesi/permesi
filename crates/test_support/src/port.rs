//! Ports for services that a test starts as a process of its own.

use anyhow::{Result, bail};
use std::{
    net::TcpListener,
    sync::atomic::{AtomicU16, Ordering},
};

/// Below the range from which Linux gives ports to connections and to containers. A port from that
/// range can be taken by another test before the service listens on it.
const FIRST: u16 = 20_000;
const COUNT: u16 = 12_000;

static NEXT: AtomicU16 = AtomicU16::new(0);

/// Return a port of 127.0.0.1 that nobody listens on. A process never gets the same one twice, and
/// each process starts at another place.
///
/// # Errors
/// Fails when a hundred ports in a row are taken.
pub fn free() -> Result<u16> {
    let start = u16::try_from(std::process::id().wrapping_mul(97) % u32::from(COUNT))?;
    for _ in 0..100 {
        let step = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = FIRST + (start + step % COUNT) % COUNT;
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Ok(port);
        }
    }
    bail!("no free port")
}
