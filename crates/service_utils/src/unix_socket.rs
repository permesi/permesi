//! The socket file of a service that listens on a Unix socket.
//!
//! A socket file outlives a process that was killed, so a service has to remove the old one before
//! it can listen again. The path comes from the configuration. A mistake there must not delete
//! another file, and a second start must not take the socket away from the running service.

use anyhow::{Context, Result, bail};
use std::{
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tokio::net::{UnixListener, UnixStream};
use tracing::warn;

/// The file that belongs to a listener made by [`bind`].
#[derive(Debug)]
pub struct SocketFile {
    path: PathBuf,
    /// Device and inode, which tell this file from one that another process put in its place.
    identity: (u64, u64),
}

/// Listens on `path`, for the owner and the group only; a reverse proxy joins that group. A socket
/// that nobody listens on any more is replaced.
///
/// # Errors
/// Returns an error if the path is something else than a socket, if another process still answers
/// there, or if the socket cannot be created.
pub async fn bind(path: &Path) -> Result<(UnixListener, SocketFile)> {
    let shown = path.display();
    match std::fs::symlink_metadata(path) {
        Ok(found) if !found.file_type().is_socket() => {
            bail!("{shown} exists and is not a socket; it was left unchanged")
        }
        Ok(_) => match UnixStream::connect(path).await {
            Err(err) if err.kind() == ErrorKind::ConnectionRefused => std::fs::remove_file(path)
                .with_context(|| format!("Failed to remove the old socket {shown}"))?,
            Err(err) => {
                return Err(err).with_context(|| format!("Cannot tell whether {shown} is in use"));
            }
            Ok(_) => bail!("another process already listens on {shown}"),
        },
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err).with_context(|| format!("Failed to look at {shown}")),
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("Failed to bind Unix socket {shown}"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .context("Failed to set socket permissions")?;
    let made = std::fs::symlink_metadata(path).context("Failed to look at the new socket")?;
    let file = SocketFile {
        path: path.to_owned(),
        identity: (made.dev(), made.ino()),
    };
    Ok((listener, file))
}

impl SocketFile {
    /// Removes the file at shutdown, unless another process replaced it meanwhile.
    pub fn remove(self) {
        let own = std::fs::symlink_metadata(&self.path)
            .is_ok_and(|found| (found.dev(), found.ino()) == self.identity);
        if own && let Err(err) = std::fs::remove_file(&self.path) {
            warn!(error = %err, "Failed to remove unix socket on shutdown");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory() -> Result<PathBuf> {
        let path = std::env::temp_dir().join(format!("unix-socket-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path)?;
        Ok(path)
    }

    #[tokio::test]
    async fn bind_replaces_only_an_abandoned_socket() -> Result<()> {
        let directory = directory()?;
        let path = directory.join("service.sock");

        std::fs::write(&path, "precious")?;
        assert!(bind(&path).await.is_err(), "another file is not a socket");
        assert_eq!(std::fs::read_to_string(&path)?, "precious");
        std::fs::remove_file(&path)?;

        let (listener, abandoned) = bind(&path).await?;
        assert!(bind(&path).await.is_err(), "the first service still runs");
        UnixStream::connect(&path).await?;
        drop(listener);
        let (_listener, file) = bind(&path).await?;
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o660
        );

        // The one that was replaced must not remove its successor's file.
        if abandoned.identity != file.identity {
            abandoned.remove();
            assert!(path.exists());
        }
        file.remove();
        assert!(!path.exists());
        std::fs::remove_dir(&directory)?;
        Ok(())
    }
}
