//! OpenBao-owned RS256 signing with an explicitly selected, independently verified version.
//!
//! Flow Overview: read current shared metadata, select one retained RSA version for the
//! exchange, ask OpenBao to sign each compact JWT, and verify the returned signature against
//! that version before exposure. Private keys and active-version authority never live here.

use anyhow::{Context as _, Result, bail, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use http::Method;
use rsa::{Pkcs1v15Sign, PublicKey, pkcs8::DecodePublicKey as _, traits::PublicKeyParts as _};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::sync::PoisonError;

use super::{OAuthState, parse_jwks, rsa_kid};

/// Public verification material for one exchange; it confers no signing authority.
pub(crate) struct SigningKey {
    pub(super) version: u64,
    key: PublicKey,
    kid: String,
}

/// Which version signs, as this replica saw it last. Only for the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Signer {
    Version(u64),
    /// No version may sign yet.
    Waiting,
}

impl OAuthState {
    /// Whether the log doesn't say this yet. Every token request asks, so it says each change once.
    fn signer_changed(&self, signer: Signer) -> bool {
        self.signer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(signer)
            != Some(signer)
    }

    /// Resolves the current OpenBao version afresh so different replicas share signing authority.
    /// Never reads or writes the public cache: delayed reads cannot overwrite newer JWKS.
    pub(crate) async fn signing_key(&self) -> Result<SigningKey> {
        let path = format!(
            "/v1/{}/keys/{}",
            self.transit_mount, self.config.signing_key
        );
        let response = self
            .transport
            .request_json(
                Method::GET,
                &path,
                self.token().as_ref().map(ExposeSecret::expose_secret),
                None,
            )
            .await?;
        ensure!(response.status.is_success(), "signing unavailable");
        parse_jwks(&response.body)?;
        let data = response.body.get("data").context("missing key")?;
        let latest = data
            .get("latest_version")
            .and_then(Value::as_u64)
            .context("missing version")?;
        let versions = data
            .get("keys")
            .and_then(Value::as_object)
            .context("missing keys")?;
        let mut ordered = versions
            .iter()
            .map(|(version, record)| Ok((version.parse::<u64>()?, record)))
            .collect::<Result<Vec<_>>>()?;
        ordered.sort_by_key(|(version, _)| *version);
        ensure!(
            ordered
                .last()
                .is_some_and(|(version, _)| *version == latest),
            "inconsistent active key"
        );
        // OpenBao signs with no version below this one, although it still publishes them.
        let usable = data
            .get("min_encryption_version")
            .and_then(Value::as_u64)
            .unwrap_or_default();
        ordered.retain(|(version, _)| *version >= usable);
        let Some((version, record)) = published_signing_version(
            ordered,
            self.config.signing_key_delay,
            self.config.jwks_cache_ttl,
            jiff::Timestamp::now(),
        )?
        else {
            if self.signer_changed(Signer::Waiting) {
                tracing::warn!(
                    key = %self.config.signing_key,
                    newest_version = latest,
                    wait_seconds = self.config.jwks_cache_ttl,
                    "No version of the signing key may sign yet, because not every replica publishes it: no tokens until then"
                );
            }
            bail!("no signing version is published everywhere yet");
        };
        let pem = record
            .get("public_key")
            .and_then(Value::as_str)
            .context("missing public key")?;
        let key = PublicKey::from_public_key_pem(pem)?;
        let kid = rsa_kid(
            &URL_SAFE_NO_PAD.encode(key.n_bytes()),
            &URL_SAFE_NO_PAD.encode(key.e_bytes()),
        );
        if self.signer_changed(Signer::Version(version)) {
            tracing::info!(
                key = %self.config.signing_key,
                version,
                kid,
                "Tokens are signed with this version of the signing key"
            );
        }
        Ok(SigningKey { version, key, kid })
    }

    /// Signs fixed-algorithm JWTs through transit, checks exact version and verifies RS256.
    /// Untrusted OpenBao responses cannot substitute a kid, algorithm, payload or signature.
    pub(crate) async fn sign_jwt<T: Serialize>(
        &self,
        key: &SigningKey,
        typ: &str,
        claims: &T,
    ) -> Result<SecretString> {
        let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(
            &json!({"alg":"RS256", "typ":typ, "kid":key.kid}),
        )?);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
        let input = format!("{header}.{payload}");
        let path = format!(
            "/v1/{}/sign/{}",
            self.transit_mount, self.config.signing_key
        );
        let response = self
            .transport
            .request_json(
                Method::POST,
                &path,
                self.token().as_ref().map(ExposeSecret::expose_secret),
                Some(&json!({
                    "input":STANDARD.encode(input.as_bytes()), "key_version":key.version,
                    "hash_algorithm":"sha2-256", "signature_algorithm":"pkcs1v15", "prehashed":false
                })),
            )
            .await?;
        ensure!(response.status.is_success(), "signing unavailable");
        let signature = response
            .body
            .get("data")
            .and_then(|v| v.get("signature"))
            .and_then(Value::as_str)
            .context("missing signature")?;
        let prefix = format!("vault:v{}:", key.version);
        let signature = STANDARD.decode(
            signature
                .strip_prefix(&prefix)
                .context("wrong signing version")?,
        )?;
        key.key.verify(
            Pkcs1v15Sign::new::<Sha256>(),
            &Sha256::digest(input.as_bytes()),
            &signature,
        )?;
        Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)).into())
    }
}

/// Chooses the version that signs now, among those that are published. Gateways keep the published keys
/// for some minutes and refuse a token with a key that they don't know, so a new one waits:
/// 1. the newest version that is older than `delay`;
/// 2. otherwise the oldest one that every replica publishes by now, which is older than `cache`. That is
///    the case after a leaked key was withdrawn and only the new one is left;
/// 3. otherwise none.
///
/// The first version of a key counts as old. `OpenBao` supplies the creation time, so a restarted
/// replica makes the same choice.
fn published_signing_version(
    versions: Vec<(u64, &Value)>,
    delay: i64,
    cache: i64,
    now: jiff::Timestamp,
) -> Result<Option<(u64, &Value)>> {
    let mut ages = Vec::new();
    for (version, record) in versions {
        let age = if version == 1 {
            i64::MAX
        } else {
            let created = record
                .get("creation_time")
                .and_then(Value::as_str)
                .context("missing OpenBao key creation time")?
                .parse::<jiff::Timestamp>()?;
            now.duration_since(created).as_secs()
        };
        ages.push((age, version, record));
    }
    let settled = ages.iter().rev().find(|(age, ..)| *age >= delay);
    Ok(settled
        .or_else(|| ages.iter().find(|(age, ..)| *age >= cache))
        .map(|(_, version, record)| (*version, *record)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The version that signs, for versions with these ages in seconds, with the default times.
    fn chosen(ages: &[(u64, i64)]) -> Result<Option<u64>> {
        let now = jiff::Timestamp::from_second(2_000_000_000)?;
        let records = ages
            .iter()
            .map(|(version, age)| {
                let created = now.checked_sub(jiff::SignedDuration::from_secs(*age))?;
                Ok((*version, json!({"creation_time": created.to_string()})))
            })
            .collect::<Result<Vec<_>>>()?;
        let versions = records.iter().map(|(version, record)| (*version, record));
        Ok(
            published_signing_version(versions.collect(), 900, 30, now)?
                .map(|(version, _)| version),
        )
    }

    #[test]
    fn signing_version_waits_until_gateways_know_it() -> Result<()> {
        for (ages, expected) in [
            // An ordinary rotation.
            (vec![(4, 90_000), (5, 0)], Some(4)),
            (vec![(4, 90_000), (5, 899)], Some(4)),
            (vec![(4, 90_000), (5, 900)], Some(5)),
            // Rotated twice within the delay: neither new one signs before its time.
            (vec![(4, 90_000), (5, 600), (6, 10)], Some(4)),
            (vec![(4, 90_000), (5, 1_000), (6, 410)], Some(5)),
            // A leaked key was withdrawn, so only new ones are left.
            (vec![(5, 0)], None),
            (vec![(5, 29)], None),
            (vec![(5, 30)], Some(5)),
            (vec![(5, 60), (6, 40)], Some(5)),
            (vec![(5, 60), (6, 10)], Some(5)),
            (vec![(5, 20), (6, 10)], None),
            // The first version of a new installation signs at once.
            (vec![(1, 0)], Some(1)),
            (vec![(1, 100), (2, 50)], Some(1)),
            (vec![(1, 1_000), (2, 900)], Some(2)),
        ] {
            assert_eq!(chosen(&ages)?, expected, "{ages:?}");
        }
        Ok(())
    }
}
