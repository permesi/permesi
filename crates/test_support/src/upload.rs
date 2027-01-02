//! Files that a container gets in one transfer per directory.
//!
//! testcontainers sends every file given as content in a request of its own, and for each of them
//! Podman mounts the container and starts a process. With eight tests at once, the 21 SQL files of a
//! database doubled the time it needs to start. A directory of the host goes in one request, so the
//! files are written to a private one first, which exists until this value is dropped.

use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, Permissions},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
};
use testcontainers::{ContainerRequest, GenericImage, ImageExt};

/// Files waiting to be copied, by directory of the container.
#[derive(Debug)]
pub(crate) struct Upload {
    root: PathBuf,
    directories: BTreeMap<PathBuf, PathBuf>,
}

impl Upload {
    /// Writes `files`, given by absolute path in the container and content. Of two files with the
    /// same path the later one counts.
    ///
    /// # Errors
    /// Fails for a path that is not in a directory of its own below `/tmp`, because the copy sets the
    /// owner and mode of that directory, and when a file cannot be written.
    pub(crate) fn new<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> Result<Self> {
        let root = std::env::temp_dir().join(crate::unique_name("upload"));
        DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .context("could not create a directory for the files of a container")?;
        let mut upload = Self {
            root,
            directories: BTreeMap::new(),
        };
        for (path, content) in files {
            upload.add(Path::new(path), content)?;
        }
        Ok(upload)
    }

    fn add(&mut self, path: &Path, content: &str) -> Result<()> {
        let (Some(directory), Some(name)) = (path.parent(), path.file_name()) else {
            anyhow::bail!("{} is no path of a file", path.display());
        };
        ensure!(
            directory.parent() == Some(Path::new("/tmp")),
            "{} must be in a directory of its own below /tmp",
            path.display()
        );
        let source = if let Some(source) = self.directories.get(directory) {
            source.clone()
        } else {
            let source = self.root.join(self.directories.len().to_string());
            fs::create_dir(&source)?;
            // The modes go into the container; the umask of the host must not decide them.
            fs::set_permissions(&source, Permissions::from_mode(0o755))?;
            self.directories
                .insert(directory.to_path_buf(), source.clone());
            source
        };
        let file = source.join(name);
        fs::write(&file, content)?;
        fs::set_permissions(&file, Permissions::from_mode(0o644))?;
        Ok(())
    }

    /// Has the files copied into the container before it starts.
    pub(crate) fn attach(
        &self,
        image: ContainerRequest<GenericImage>,
    ) -> ContainerRequest<GenericImage> {
        self.directories.iter().fold(image, |image, (to, from)| {
            image.with_copy_to(to.to_string_lossy(), from.as_path())
        })
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_sends_each_directory_once_and_cleans_up() -> Result<()> {
        let upload = Upload::new([
            ("/tmp/first/a.sql", "old"),
            ("/tmp/first/b.sql", "b"),
            ("/tmp/second/a.sql", "other"),
            ("/tmp/first/a.sql", "new"),
        ])?;
        let request = upload.attach(GenericImage::new("postgres", "19.0").into());
        assert_eq!(request.copy_to_sources().count(), 2);

        let first = upload
            .directories
            .get(Path::new("/tmp/first"))
            .context("no first directory")?;
        assert_eq!(fs::read_to_string(first.join("a.sql"))?, "new");
        assert_eq!(fs::read_to_string(first.join("b.sql"))?, "b");
        let mode = fs::metadata(first.join("a.sql"))?.permissions().mode();
        assert_eq!(mode & 0o777, 0o644);

        let root = upload.root.clone();
        drop(upload);
        assert!(!root.exists());
        Ok(())
    }

    #[test]
    fn upload_refuses_a_path_that_would_change_a_shared_directory() {
        for path in [
            "/tmp/a.sql",
            "/etc/a.sql",
            "/tmp/x/y/a.sql",
            "tmp/x/a.sql",
            "/",
        ] {
            assert!(Upload::new([(path, "")]).is_err(), "{path}");
        }
    }
}
