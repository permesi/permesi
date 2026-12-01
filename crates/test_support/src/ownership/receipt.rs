//! Exclusive, bounded append-only file for one process's fixture evidence.

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Mutex,
};

const MAX_EVENTS: usize = 1024;
const MAX_LINE: usize = 4096;

pub(super) struct Receipt(Mutex<Writer>);

struct Writer {
    file: File,
    remaining: usize,
}

impl Receipt {
    /// Exclusively opens a fresh private file without truncating a previous invocation.
    pub(super) fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let parent = path
            .parent()
            .filter(|_| path.is_absolute())
            .context("Ownership receipt path must be absolute")?;
        ensure!(
            parent.canonicalize()? == parent,
            "Ownership receipt directory must be a physical path"
        );
        let directory = File::open(parent).context("Cannot open ownership receipt directory")?;
        let metadata = directory.metadata()?;
        ensure!(
            metadata.is_dir() && metadata.permissions().mode() & 0o7777 == 0o700,
            "Ownership receipt requires a mode-0700 directory"
        );
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .context("Cannot create a fresh ownership receipt")?;
        ensure!(
            file.metadata()?.permissions().mode() & 0o7777 == 0o600,
            "Ownership receipt file must be mode 0600"
        );
        let receipt = Self(Mutex::new(Writer {
            file,
            remaining: MAX_EVENTS,
        }));
        receipt.append(&serde_json::json!({"event": "run", "version": 1}))?;
        directory
            .sync_all()
            .context("Cannot sync ownership receipt directory")?;
        Ok(receipt)
    }

    /// Serializes concurrent writers and makes each accepted line crash-durable.
    pub(super) fn append(&self, event: &impl Serialize) -> Result<()> {
        let mut bytes = serde_json::to_vec(event)?;
        bytes.push(b'\n');
        ensure!(
            bytes.len() <= MAX_LINE,
            "Ownership receipt line exceeds its bound"
        );
        let mut writer = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("Ownership receipt writer poisoned"))?;
        ensure!(
            writer.remaining > 0,
            "Ownership receipt writer exhausted or unavailable"
        );
        let remaining = writer.remaining - 1;
        writer.remaining = 0; // Never append past a failed or torn write.
        writer.file.write_all(&bytes)?;
        writer.file.sync_all()?;
        writer.remaining = remaining;
        Ok(())
    }
}
