//! Optional creation evidence for a single native reliability invocation.
//!
//! Flow Overview: sync a private intent before each named Testcontainers start
//! (including a potential generated network create), then sync the returned ID
//! and project exact metadata through the same engine client. Testcontainers can
//! retry a create with the same name internally; the intent covers that name,
//! but cannot observe intermediate outcomes inside the runner. Unmatched intents,
//! missing metadata and malformed lines are unresolved, not evidence of absence;
//! even complete metadata is not a teardown result. Never retain raw responses,
//! mount paths or engine errors.

use anyhow::{Result, ensure};
use serde::Serialize;
use std::{env, future::Future, sync::OnceLock};
use testcontainers::{
    bollard::{
        models::ContainerInspectResponse,
        query_parameters::{InspectContainerOptions, InspectNetworkOptions},
    },
    core::client::docker_client_instance,
};
use tokio::time::{Duration, timeout};

use crate::TestNetwork;
use receipt::Receipt;
mod receipt;

const MAX_MOUNTS: usize = 16;
const LOOKUP_BUDGET: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub(crate) struct Capture<'a> {
    receipt: &'a Receipt,
    network: TestNetwork,
}

tokio::task_local! {
    static CAPTURE: Capture<'static>;
}

/// Enables receipt capture only during this reliability fixture's startup.
///
/// # Errors
/// Returns a receipt error if the opt-in path cannot be exclusively opened or written,
/// or propagates a fixture startup error.
pub async fn record_fixture<T>(
    network: &TestNetwork,
    start: impl Future<Output = Result<T>>,
) -> Result<T> {
    static RECEIPT: OnceLock<Result<Option<Receipt>>> = OnceLock::new();
    match RECEIPT
        .get_or_init(|| {
            env::var_os("PERMESI_EMAIL_FIXTURE_RECEIPT")
                .map(Receipt::open)
                .transpose()
        })
        .as_ref()
        .map_err(|err| anyhow::anyhow!("{err}"))?
    {
        Some(receipt) => {
            CAPTURE
                .scope(
                    Capture {
                        receipt,
                        network: network.clone(),
                    },
                    start,
                )
                .await
        }
        None => start.await,
    }
}

impl Capture<'static> {
    /// Reads the scope of this start, without enabling capture in other callers.
    pub(crate) fn current() -> Option<Self> {
        CAPTURE.try_with(Clone::clone).ok()
    }
}

impl Capture<'_> {
    /// Records the exact name before its start can request either object.
    pub(crate) fn intent(
        &self,
        name: &str,
        network: Option<&str>,
        expects_volume: bool,
    ) -> Result<Attempt<'_>> {
        let network = match network {
            Some(name) => {
                ensure!(
                    name == self.network.name(),
                    "Ownership receipt requires its generated network"
                );
                Some(self.network.name())
            }
            None => None,
        };
        self.receipt.append(&Event::Intent { name, network })?;
        Ok(Attempt {
            receipt: self.receipt,
            network,
            expects_volume,
        })
    }
}

pub(crate) struct Attempt<'a> {
    receipt: &'a Receipt,
    network: Option<&'a str>,
    expects_volume: bool,
}

impl Attempt<'_> {
    /// Saves the returned ID before awaiting any further evidence; no new engine writes.
    pub(crate) async fn observe(self, name: &str, id: &str) -> Result<()> {
        ensure!(
            full_id(id),
            "Ownership receipt received an invalid container ID"
        );
        self.receipt.append(&Event::Started { name, id })?;
        // Never propagate engine diagnostics: the API may include sensitive fields.
        // The inspect response is large; do not embed its optional future in every fixture caller.
        let lookup = timeout(LOOKUP_BUDGET, Box::pin(self.lookup(name, id))).await;
        let metadata = match &lookup {
            Ok(Ok(Some(metadata))) => Some(metadata),
            Ok(Ok(None) | Err(_)) | Err(_) => None,
        };
        self.receipt.append(&Event::Metadata { id, metadata })
    }

    /// Projects only metadata from the exact owned container and generated network.
    async fn lookup(&self, name: &str, id: &str) -> Result<Option<Metadata>> {
        let client = docker_client_instance().await?;
        let inspect = client
            .inspect_container(id, None::<InspectContainerOptions>)
            .await?;
        let Some(mut metadata) = Metadata::project(&inspect, (name, id), self) else {
            return Ok(None);
        };
        if metadata.network_id.is_none()
            && let Some(name) = self.network
            && inspect
                .network_settings
                .as_ref()
                .and_then(|settings| settings.networks.as_ref())
                .is_some_and(|networks| networks.contains_key(name))
        {
            // Some compatible endpoints omit the ID from the container attachment.
            if let Ok(Ok(network)) = timeout(
                Duration::from_secs(1),
                client.inspect_network(name, None::<InspectNetworkOptions>),
            )
            .await
                && network.name.as_deref() == Some(name)
            {
                metadata.network_id = network.id.filter(|id| full_id(id));
            }
        }
        Ok(Some(metadata))
    }
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Event<'a> {
    Intent {
        name: &'a str,
        network: Option<&'a str>,
    },
    Started {
        name: &'a str,
        id: &'a str,
    },
    Metadata {
        id: &'a str,
        metadata: Option<&'a Metadata>,
    },
}

#[derive(Serialize)]
struct Metadata {
    image_id: Option<String>,
    network_id: Option<String>,
    volumes: Vec<String>,
    volumes_complete: bool,
}

impl Metadata {
    /// Accepts only the exact created object and the fixture's generated network and volume names.
    fn project(
        inspect: &ContainerInspectResponse,
        (name, id): (&str, &str),
        attempt: &Attempt<'_>,
    ) -> Option<Self> {
        if inspect.id.as_deref() != Some(id)
            || inspect
                .name
                .as_deref()
                .map(|name| name.trim_start_matches('/'))
                != Some(name)
        {
            return None;
        }
        let image_id = inspect
            .image
            .as_ref()
            .filter(|id| full_id(id.strip_prefix("sha256:").unwrap_or(id)))
            .cloned();
        let network_id = attempt
            .network
            .and_then(|name| {
                inspect
                    .network_settings
                    .as_ref()?
                    .networks
                    .as_ref()?
                    .get(name)?
                    .network_id
                    .as_ref()
            })
            .filter(|id| full_id(id))
            .cloned();
        let mut volumes = Vec::new();
        let mut volumes_complete = false;
        if let Some(mounts) = &inspect.mounts {
            volumes_complete = mounts.len() <= MAX_MOUNTS;
            for mount in mounts.iter().take(MAX_MOUNTS) {
                match (mount.typ.as_deref(), mount.name.as_deref()) {
                    (Some("volume"), Some(name)) if volume_name(name) => {
                        volumes.push(name.to_owned());
                    }
                    (Some("bind" | "tmpfs" | "npipe" | "image"), _) => {}
                    _ => volumes_complete = false,
                }
            }
            volumes_complete &= !attempt.expects_volume || !volumes.is_empty();
        }
        Some(Self {
            image_id,
            network_id,
            volumes,
            volumes_complete,
        })
    }
}

/// Rejects partial IDs, paths and unbounded values from the engine.
fn full_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Accepts only a single engine volume-name token, not any path.
fn volume_name(name: &str) -> bool {
    name.len() <= 128
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

#[cfg(test)]
mod tests;
