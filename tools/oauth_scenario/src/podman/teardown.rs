//! Read-only evidence for the exact native Mailpit fixture objects.
//!
//! Flow Overview: observe labeled identities and their mounted volumes before
//! the existing remover runs; check those same identities afterward. Never infer
//! a successful creation or complete volume account from a missing name.

mod receipt;
mod volume;

use super::Podman;
use crate::{
    error::{Result, Safe as _, check},
    files::atomic_write,
    process::output,
};
use jiff::Timestamp;
use receipt::{Container, Creation, MAX_VOLUMES, Object, Presence, Receipt, Volume, valid_id};
use std::{path::Path, time::Duration};

const NETWORK: &str = "{{index .Labels \"io.permesi.scenario\"}} {{.ID}}";
const CONTAINER: &str = concat!(
    "{{index .Config.Labels \"io.permesi.scenario\"}} {{.ID}}",
    "{{range .Mounts}}{{if eq .Type \"volume\"}}{{printf \"\\nv:%s\" .Name}}{{end}}{{end}}"
);
const PROBE_SECONDS: u64 = 2;
const PHASE_BUDGET: Duration = Duration::from_secs(12);

/// In-memory creation tracking; the clock bound is not part of the public receipt.
pub struct Teardown {
    receipt: Receipt,
    started: Timestamp,
}

impl Default for Teardown {
    fn default() -> Self {
        Self {
            receipt: Receipt::default(),
            started: Timestamp::now(),
        }
    }
}

impl Teardown {
    /// Marks the attempt before awaiting the engine.
    pub(super) const fn network_started(&mut self) {
        self.receipt.network.creation = Creation::Unresolved;
    }

    /// Podman reports the newly created network's name, not its ID.
    pub(super) fn network_created(&mut self, output: &[u8], network: &str) {
        if std::str::from_utf8(output).is_ok_and(|name| name.trim() == network) {
            self.receipt.network.creation = Creation::Succeeded;
        }
    }

    /// Marks the attempt before awaiting the engine.
    pub(super) fn container_started(&mut self, suffix: &str) {
        if let Some(entry) = self.container(suffix) {
            entry.object.creation = Creation::Unresolved;
        }
    }

    /// Keeps a successful run's full ID even if it disappears before inspection.
    pub(super) fn container_created(&mut self, suffix: &str, output: &[u8]) {
        if let Some(entry) = self.container(suffix)
            && let Ok(id) = std::str::from_utf8(output)
            && valid_id(id.trim())
        {
            entry.object.creation = Creation::Succeeded;
            entry.object.id = Some(id.trim().to_owned());
        }
    }

    /// Returns only the three containers created by the native Mailpit fixture.
    fn container(&mut self, suffix: &str) -> Option<&mut Container> {
        match suffix {
            "postgres" => Some(&mut self.receipt.postgres),
            "openbao" => Some(&mut self.receipt.openbao),
            "mailpit" => Some(&mut self.receipt.mailpit),
            _ => None,
        }
    }

    /// Captures projection fields while the mount relationships still exist.
    pub async fn capture(&mut self, engine: &Podman) {
        let receipt = &mut self.receipt;
        receipt.run_id.clone_from(&engine.run_id);
        // On timeout, unvisited entries keep their incomplete defaults.
        let _deadline = tokio::time::timeout(PHASE_BUDGET, async {
            if !matches!(receipt.network.creation, Creation::NotAttempted)
                && let Some(bytes) = inspect(engine, "network", NETWORK, &engine.network).await
                && let Some((id, _)) = projection(&bytes, &engine.run_id)
            {
                receipt.network.id = Some(id.to_owned());
            }
            for (suffix, entry) in [
                ("postgres", &mut receipt.postgres),
                ("openbao", &mut receipt.openbao),
                ("mailpit", &mut receipt.mailpit),
            ] {
                capture_container(engine, suffix, entry, self.started).await;
            }
        })
        .await;
    }

    /// Records presence after original cleanup, regardless of its verdict.
    pub async fn finish(&mut self, engine: &Podman, cleanup_ok: bool) {
        let receipt = &mut self.receipt;
        receipt.cleanup_ok = cleanup_ok;
        // An interrupted probe never changes the default `unverified` to `absent`.
        let _deadline = tokio::time::timeout(PHASE_BUDGET, async {
            verify_object(engine, "network", &engine.network, &mut receipt.network).await;
            for (suffix, entry) in [
                ("postgres", &mut receipt.postgres),
                ("openbao", &mut receipt.openbao),
                ("mailpit", &mut receipt.mailpit),
            ] {
                let name = format!("{}-{suffix}", engine.network);
                verify_object(engine, "container", &name, &mut entry.object).await;
                for volume in &mut entry.volumes {
                    volume.presence = presence(engine, "volume", &volume.name).await;
                }
            }
        })
        .await;
    }

    /// Writes the redacted receipt privately and atomically beside the recovery journal.
    pub fn write(&self, directory: &Path) -> Result<()> {
        check(self.receipt.valid(), "Invalid Mailpit teardown receipt.")?;
        let bytes =
            serde_json::to_vec(&self.receipt).safe("Cannot encode Mailpit teardown receipt.")?;
        check(
            u64::try_from(bytes.len()).is_ok_and(|len| len <= receipt::MAX_BYTES),
            "Oversized Mailpit teardown receipt.",
        )?;
        atomic_write(directory, receipt::FILE, &bytes)
    }
}

/// Reads a narrow projection; does not retrieve environments, paths, or full inspect output.
async fn inspect(engine: &Podman, kind: &str, template: &str, name: &str) -> Option<Vec<u8>> {
    output(
        engine
            .command()
            .args([kind, "inspect", "--format", template, name]),
        PROBE_SECONDS,
    )
    .await
    .ok()
}

/// Accepts only the exact ownership label and a full engine ID before exposing mount fields.
fn projection<'a>(
    bytes: &'a [u8],
    run_id: &str,
) -> Option<(&'a str, impl Iterator<Item = &'a str>)> {
    let mut lines = std::str::from_utf8(bytes).ok()?.lines();
    let (label, id) = lines.next()?.split_once(' ')?;
    (label == run_id && valid_id(id)).then_some((id, lines))
}

/// Follows only direct anonymous volume mounts of the matching container; no named mounts are supplied.
async fn capture_container(
    engine: &Podman,
    suffix: &str,
    entry: &mut Container,
    started: Timestamp,
) {
    if matches!(entry.object.creation, Creation::NotAttempted) {
        return;
    }
    let name = format!("{}-{suffix}", engine.network);
    let target = entry.object.id.as_deref().unwrap_or(&name);
    let Some(bytes) = inspect(engine, "container", CONTAINER, target).await else {
        return;
    };
    let Some((id, mounts)) = projection(&bytes, &engine.run_id) else {
        return;
    };
    if entry
        .object
        .id
        .as_deref()
        .is_some_and(|expected| id != expected)
    {
        return;
    }
    entry.object.id = Some(id.to_owned());
    let mut complete = true;
    for (index, mount) in mounts.enumerate() {
        if index == MAX_VOLUMES {
            return;
        }
        let Some(name) = mount.strip_prefix("v:").filter(|name| valid_id(name)) else {
            complete = false;
            continue;
        };
        let owned = inspect(engine, "volume", volume::PROJECTION, name)
            .await
            .is_some_and(|bytes| volume::attributable(&bytes, name, started..=Timestamp::now()));
        if owned {
            entry.volumes.push(Volume {
                name: name.to_owned(),
                presence: Presence::Unverified,
            });
        } else {
            complete = false;
        }
    }
    entry.volumes_complete = complete;
}

/// Checks the full ID and the planned name separately; a name miss cannot replace an ID probe.
async fn verify_object(engine: &Podman, kind: &str, name: &str, object: &mut Object) {
    if matches!(object.creation, Creation::NotAttempted) {
        return;
    }
    if let Some(id) = &object.id {
        object.by_id = presence(engine, kind, id).await;
    }
    object.by_name = presence(engine, kind, name).await;
}

/// Uses the same selected engine and status-only command as the existing remover.
async fn presence(engine: &Podman, kind: &str, target: &str) -> Presence {
    classify(&engine.exists(kind, target, PROBE_SECONDS).await)
}

/// Podman's exit 1 is the only positive evidence of absence.
fn classify(exit: &Result<Option<i32>>) -> Presence {
    match exit {
        Ok(Some(0)) => Presence::Present,
        Ok(Some(1)) => Presence::Absent,
        Ok(Some(125)) => Presence::EngineError,
        Ok(Some(_) | None) | Err(_) => Presence::ProbeFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existence_reports_absence_only_for_exit_one() {
        for status in [None, Some(2), Some(125)] {
            assert!(!matches!(classify(&Ok(status)), Presence::Absent));
        }
        assert!(!matches!(
            classify(&Err(crate::error::Failure::harness("probe deadline"))),
            Presence::Absent
        ));
        assert!(matches!(classify(&Ok(Some(0))), Presence::Present));
        assert!(matches!(classify(&Ok(Some(1))), Presence::Absent));
    }

    #[test]
    fn projection_rejects_another_labels_identity() -> Result<()> {
        let id = "a".repeat(64);
        let bytes = format!("another-run {id}\nv:{id}\n");
        assert!(projection(bytes.as_bytes(), "this-run").is_none());
        let (observed, mounts) = projection(bytes.as_bytes(), "another-run")
            .ok_or_else(|| crate::error::Failure::harness("Expected owned projection."))?;
        assert_eq!(observed, id);
        assert_eq!(mounts.collect::<Vec<_>>(), [format!("v:{id}")]);
        Ok(())
    }

    #[test]
    fn receipt_rejects_arbitrary_strings_and_fields() -> Result<()> {
        let mut record = Receipt {
            run_id: format!("{}-1", "a".repeat(32)),
            ..Receipt::default()
        };
        assert!(record.valid());
        let mut json = serde_json::to_value(&record).safe("Cannot serialize test receipt.")?;
        json.as_object_mut()
            .ok_or_else(|| crate::error::Failure::harness("Expected serialized receipt object."))?
            .insert("environment".to_owned(), "not receipt metadata".into());
        assert!(serde_json::from_value::<Receipt>(json).is_err());

        record.postgres.volumes.push(Volume {
            name: "/private/mount".to_owned(),
            presence: Presence::Unverified,
        });
        assert!(!record.valid());
        Ok(())
    }
}
