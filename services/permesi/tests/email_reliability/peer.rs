//! Loopback SMTP gate and exact-byte transfer to the owned Mailpit sink.
//!
//! Flow Overview: gate the candidate at its RCPT and final DATA replies, then
//! submit its unchanged envelope and DATA to Mailpit on a separate short-lived
//! connection. Mailpit's own idle budget cannot time out the candidate session.

use anyhow::{Context, Result, ensure};
use std::net::{Ipv4Addr, SocketAddr};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::{TcpListener, TcpStream},
    time::Instant,
};

pub(super) struct Relay {
    candidate: BufReader<TcpStream>,
    mail: String,
    rcpt: String,
    pub(super) connected_at: Instant,
}

impl Relay {
    /// Restores only the address initially configured in the served replica.
    pub(super) async fn bind(address: SocketAddr) -> Result<TcpListener> {
        TcpListener::bind(address)
            .await
            .context("Cannot restore the original relay address")
    }

    /// Completes the greeting and MAIL exchange, then returns on the exact recipient command.
    /// The candidate has not received its RCPT reply yet and PIPELINING is not advertised.
    pub(super) async fn await_rcpt(listener: &TcpListener, email: &str) -> Result<Self> {
        let (socket, _) = listener.accept().await?;
        let connected_at = Instant::now();
        let mut candidate = BufReader::new(socket);
        candidate
            .get_mut()
            .write_all(b"220 fixture ESMTP\r\n")
            .await?;
        command(&mut candidate, "EHLO ").await?;
        candidate.get_mut().write_all(b"250 fixture\r\n").await?;
        let mail = command(&mut candidate, "MAIL FROM:").await?;
        candidate.get_mut().write_all(b"250 Sender OK\r\n").await?;
        let rcpt = command(&mut candidate, "RCPT TO:").await?;
        ensure!(
            rcpt.trim_end()
                .eq_ignore_ascii_case(&format!("RCPT TO:<{email}>")),
            "Unexpected SMTP recipient command"
        );
        Ok(Self {
            candidate,
            mail,
            rcpt,
            connected_at,
        })
    }

    /// A ready read before releasing either reply means premature advancement or socket closure.
    pub(super) async fn closed_or_advanced(&mut self) -> Result<()> {
        let mut byte = [0; 1];
        match self.candidate.read(&mut byte).await {
            Ok(0) | Err(_) => anyhow::bail!("SMTP connection closed while a reply was withheld"),
            Ok(_) => anyhow::bail!("SMTP client advanced while a reply was withheld"),
        }
    }

    /// Releases RCPT and reads exactly one fully terminated DATA frame, without acknowledging it.
    pub(super) async fn receive_data(&mut self) -> Result<String> {
        self.candidate
            .get_mut()
            .write_all(b"250 Recipient OK\r\n")
            .await?;
        command(&mut self.candidate, "DATA\r\n").await?;
        self.candidate
            .get_mut()
            .write_all(b"354 Send message\r\n")
            .await?;
        let mut message = String::new();
        loop {
            let wire = line(&mut self.candidate).await?;
            if wire == ".\r\n" {
                return Ok(message);
            }
            message.push_str(&wire);
            ensure!(
                message.len() <= 32_768,
                "Unexpected verification message size"
            );
        }
    }

    /// Positively acknowledges DATA only after Mailpit accepts the actual captured bytes.
    pub(super) async fn acknowledge(&mut self, sink: u16, message: &str) -> Result<Instant> {
        let mut sink = BufReader::new(TcpStream::connect((Ipv4Addr::LOCALHOST, sink)).await?);
        expect_reply(&mut sink, "220").await?;
        for (frame, code) in [
            ("EHLO fixture\r\n", "250"),
            (&self.mail, "250"),
            (&self.rcpt, "250"),
            ("DATA\r\n", "354"),
        ] {
            sink.get_mut().write_all(frame.as_bytes()).await?;
            expect_reply(&mut sink, code).await?;
        }
        sink.get_mut().write_all(message.as_bytes()).await?;
        sink.get_mut().write_all(b".\r\n").await?;
        expect_reply(&mut sink, "250").await?;
        self.candidate
            .get_mut()
            .write_all(b"250 Queued\r\n")
            .await?;
        Ok(Instant::now())
    }

    /// Allows a polite QUIT, but forbids a second submission on the same connection.
    pub(super) async fn finish(&mut self) -> Result<()> {
        let mut tail = String::new();
        if self.candidate.read_line(&mut tail).await? != 0 {
            ensure!(tail == "QUIT\r\n", "Unexpected second SMTP transaction");
            self.candidate
                .get_mut()
                .write_all(b"221 Goodbye\r\n")
                .await?;
        }
        Ok(())
    }
}

/// Reads a known stage without emitting SMTP envelope material on errors.
async fn command(stream: &mut BufReader<TcpStream>, prefix: &str) -> Result<String> {
    let command = line(stream).await?;
    ensure!(
        command.starts_with(prefix),
        "Unexpected candidate SMTP command stage"
    );
    Ok(command)
}

/// Reads a complete (possibly multiline) Mailpit response, reporting only a fixed failure.
async fn expect_reply(stream: &mut BufReader<TcpStream>, code: &str) -> Result<()> {
    loop {
        let reply = line(stream).await?;
        match reply
            .strip_prefix(code)
            .and_then(|rest| rest.as_bytes().first())
        {
            Some(b' ') => return Ok(()),
            Some(b'-') => (),
            _ => anyhow::bail!("Unexpected capture SMTP reply"),
        }
    }
}

/// Rejects incomplete stages and limits the size of data held by this test peer.
async fn line(stream: &mut BufReader<TcpStream>) -> Result<String> {
    let mut result = String::new();
    stream
        .take(8193)
        .read_line(&mut result)
        .await
        .map_err(|_| anyhow::anyhow!("SMTP connection broke at a protocol stage"))?;
    ensure!(
        result.ends_with("\r\n") && result.len() <= 8192,
        "Missing or invalid SMTP frame"
    );
    Ok(result)
}
