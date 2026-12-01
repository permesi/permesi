//! Offline controls for the persisted receipt and the ownership projection.

use super::*;
use anyhow::Context;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    thread,
};
use testcontainers::bollard::models::MountPoint;

const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct Scratch(PathBuf);

impl Scratch {
    /// Creates a private directory unique to this test.
    fn new() -> Result<Self> {
        let path = env::temp_dir()
            .canonicalize()?
            .join(crate::unique_name("receipt"));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    /// Removes only the isolated files created by this unit test.
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("Could not remove receipt test directory: {error}");
        }
    }
}

/// A lost start must leave its exact intent, not an inferred success or absence.
#[test]
fn receipt_keeps_incomplete_parallel_starts_distinct() -> Result<()> {
    let scratch = Scratch::new()?;
    let path = scratch.0.join("receipt");
    let receipt = Receipt::open(&path)?;
    let names = ["postgres-one", "postgres-two", "postgres-three"];
    let capture = Capture {
        receipt: &receipt,
        network: TestNetwork::new("receipt-control"),
    };
    thread::scope(|scope| -> Result<()> {
        let writes = names.map(|name| {
            let capture = &capture;
            scope.spawn(move || {
                capture.intent(name, Some(capture.network.name()), true)?;
                Ok::<_, anyhow::Error>(())
            })
        });
        for write in writes {
            write
                .join()
                .map_err(|_| anyhow::anyhow!("Receipt writer panicked"))??;
        }
        Ok(())
    })?;
    receipt.append(&Event::Started {
        name: "postgres-two",
        id: ID,
    })?;
    receipt.append(&Event::Metadata {
        id: ID,
        metadata: None,
    })?;
    let contents = fs::read_to_string(&path)?;
    let entries = contents
        .lines()
        .map(serde_json::from_str)
        .collect::<serde_json::Result<Vec<Value>>>()?;
    assert_eq!(entries.first(), Some(&json!({"event":"run","version":1})));
    let intents: BTreeSet<_> = entries
        .iter()
        .filter(|e| e["event"] == "intent")
        .filter_map(|e| Some((e["name"].as_str()?, e["network"].as_str()?)))
        .collect();
    assert_eq!(
        intents,
        BTreeSet::from(names.map(|name| (name, capture.network.name())))
    );
    let decisions: Vec<_> = entries
        .iter()
        .filter(|e| e["event"] != "intent" && e["event"] != "run")
        .cloned()
        .collect();
    assert_eq!(
        decisions,
        [
            json!({"event":"started","name":"postgres-two","id":ID}),
            json!({"event":"metadata","id":ID,"metadata":null}),
        ]
    );
    assert_eq!(entries.len(), 6);
    Ok(())
}

/// A second invocation must not append to or truncate a prior receipt.
#[test]
fn receipt_rejects_reused_or_public_destination() -> Result<()> {
    let scratch = Scratch::new()?;
    let path = scratch.0.join("receipt");
    let _receipt = Receipt::open(&path)?;
    let before = fs::read(&path)?;
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    assert!(Receipt::open(&path).is_err());
    assert_eq!(fs::read(&path)?, before);
    let public = scratch.0.join("public");
    fs::create_dir(&public)?;
    fs::set_permissions(&public, fs::Permissions::from_mode(0o755))?;
    let rejected = public.join("receipt");
    assert!(Receipt::open(&rejected).is_err());
    assert!(!rejected.exists());
    Ok(())
}

/// Missing volume links or invalid identities must not look like complete mount evidence.
#[test]
fn projection_keeps_only_exact_owned_volume_refs_and_marks_gaps() -> Result<()> {
    let scratch = Scratch::new()?;
    let receipt = Receipt::open(scratch.0.join("receipt"))?;
    let attempt = Attempt {
        receipt: &receipt,
        network: None,
        expects_volume: true,
    };
    let mut inspect = ContainerInspectResponse {
        id: Some(ID.to_owned()),
        name: Some("/postgres-one".to_owned()),
        image: Some(format!("sha256:{ID}")),
        mounts: Some(vec![MountPoint {
            typ: Some("volume".to_owned()),
            name: Some("owned-volume".to_owned()),
            source: Some("/private/source".to_owned()),
            destination: Some("/pgdata".to_owned()),
            ..MountPoint::default()
        }]),
        ..ContainerInspectResponse::default()
    };
    let project = |inspect: &ContainerInspectResponse| {
        Metadata::project(inspect, ("postgres-one", ID), &attempt).context("missing projection")
    };
    let good = project(&inspect)?;
    assert!(good.volumes_complete);
    assert_eq!(
        serde_json::to_value(good)?,
        json!({
            "image_id": format!("sha256:{ID}"), "network_id": null, "volumes": ["owned-volume"],
            "volumes_complete": true
        })
    );
    inspect.mounts = Some(vec![MountPoint {
        typ: Some("volume".to_owned()),
        name: Some("/invalid/path".to_owned()),
        ..MountPoint::default()
    }]);
    let unresolved = project(&inspect)?;
    assert!(!unresolved.volumes_complete);
    assert_eq!(unresolved.volumes, Vec::<String>::new());
    inspect.mounts = None;
    assert!(!project(&inspect)?.volumes_complete);
    inspect.id = Some("01234567".to_owned());
    assert!(project(&inspect).is_err());
    Ok(())
}
