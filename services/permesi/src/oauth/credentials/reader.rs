//! Client authentication for frequent reads, without locks and mostly without the slow hash.
//!
//! Flow Overview: load the secret's record if secret, client and application are all active now,
//! then either recognize a secret that this process verified before or verify it once with
//! Argon2. An application may ask about every request it gets; taking the row locks and the few
//! hash workers of the token endpoint for each would let these questions hold up sign-ins.
//!
//! What is remembered never decides alone. The record is read each time and must still have the
//! same hash, so a revoked secret or a disabled client is refused at once.

use std::{collections::HashMap, sync::Mutex};

use sqlx::PgPool;
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

use super::{ClientSecret, CredentialError, CredentialService, verify_secret};

/// More secrets than this in use at once only cost another verification.
const REMEMBERED: usize = 1024;

/// Fingerprints of secrets that passed Argon2, with the stored hash each one passed against.
#[derive(Default)]
pub(super) struct Verified(Mutex<HashMap<Uuid, (String, [u8; 32])>>);

impl Verified {
    fn holds(&self, secret: &ClientSecret, hash: &str) -> bool {
        let known = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        known.get(&secret.id).is_some_and(|(stored, fingerprint)| {
            stored == hash && bool::from(fingerprint.ct_eq(&secret.fingerprint()))
        })
    }

    fn remember(&self, id: Uuid, hash: String, fingerprint: [u8; 32]) {
        let mut known = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if known.len() >= REMEMBERED && !known.contains_key(&id) {
            known.clear();
        }
        known.insert(id, (hash, fingerprint));
    }
}

/// A confidential client whose secret was presented, before or after the proof.
pub(crate) enum ReaderProof {
    /// The secret is right. Only this authorizes, and only for reads in this application.
    Proved { application: Uuid },
    /// The record exists, but the secret needs the slow check. Limit attempts before it.
    Unproved(Candidate),
}

/// A presented secret together with the current record that it must match.
pub(crate) struct Candidate {
    secret: ClientSecret,
    hash: String,
    application: Uuid,
}

impl CredentialService {
    /// Finds the active record of a presented secret and recognizes a secret verified before.
    pub(crate) async fn reader(
        &self,
        pool: &PgPool,
        client: Uuid,
        supplied: &str,
    ) -> Result<ReaderProof, CredentialError> {
        let secret = ClientSecret::parse(supplied)?;
        let (hash, application): (String, Uuid) = sqlx::query_as(
            "SELECT s.secret_hash,c.application_id FROM oauth_client_secrets s
             JOIN oauth_clients c ON c.id=s.client_id AND c.client_type='confidential'
                AND c.auth_method='client_secret_basic'
                AND c.disabled_at IS NULL AND c.deleted_at IS NULL
             JOIN applications a ON a.id=c.application_id
                AND a.disabled_at IS NULL AND a.deleted_at IS NULL
             WHERE c.client_id=$1 AND s.id=$2 AND s.revoked_at IS NULL
                AND (s.expires_at IS NULL OR s.expires_at>clock_timestamp())",
        )
        .bind(client)
        .bind(secret.id)
        .fetch_optional(pool)
        .await?
        .ok_or(CredentialError::InvalidCredentials)?;
        Ok(if self.verified.holds(&secret, &hash) {
            ReaderProof::Proved { application }
        } else {
            ReaderProof::Unproved(Candidate {
                secret,
                hash,
                application,
            })
        })
    }

    /// Verifies a presented secret with Argon2 and returns its application.
    pub(crate) async fn prove(&self, candidate: Candidate) -> Result<Uuid, CredentialError> {
        let Candidate {
            secret,
            hash,
            application,
        } = candidate;
        let (id, fingerprint) = (secret.id, secret.fingerprint());
        let permit = self.permit()?;
        let hash = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            verify_secret(&secret, &hash).map(|()| hash)
        })
        .await
        .map_err(|_| CredentialError::Unavailable)??;
        self.verified.remember(id, hash, fingerprint);
        Ok(application)
    }
}
