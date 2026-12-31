//! The text of a machine's secret, `pms.<secret ID>.<256 random bits>`, and its digest.
//!
//! The prefix differs from the `pcs.` of client secrets, so one look tells which record a found
//! secret belongs to. The digest covers the whole text.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use secrecy::SecretString;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

use super::Error;
use crate::oauth::service;

/// Starts every machine secret.
const PREFIX: &str = "pms.";
const UUID_LENGTH: usize = 36;

/// A secret that was just made. Only its ID and digest may be stored.
pub(super) struct Generated {
    pub id: Uuid,
    pub text: SecretString,
    pub digest: [u8; 32],
}

/// Makes a secret from the random source of the operating system.
pub(super) fn generate() -> Result<Generated, Error> {
    let id = Uuid::new_v4();
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| service::Error::Unavailable)?;
    let text = format!("{PREFIX}{id}.{}", URL_SAFE_NO_PAD.encode(bytes));
    let digest = Sha256::digest(text.as_bytes()).into();
    Ok(Generated {
        id,
        text: text.into(),
        digest,
    })
}

/// A presented secret in its only valid spelling. It proves nothing before [`Self::matches`].
pub(super) struct MachineSecret {
    id: Uuid,
    digest: [u8; 32],
}

impl MachineSecret {
    /// Reads `pms.<ID>.<43 characters>`, exactly as this server writes it.
    pub(super) fn parse(text: &str) -> Option<Self> {
        let (id, random) = text.strip_prefix(PREFIX)?.split_once('.')?;
        let known = Uuid::parse_str(id).ok()?;
        let bytes = URL_SAFE_NO_PAD.decode(random).ok()?;
        let canonical = known.to_string() == id
            && bytes.len() == 32
            && URL_SAFE_NO_PAD.encode(&bytes) == random;
        canonical.then(|| Self {
            id: known,
            digest: Sha256::digest(text.as_bytes()).into(),
        })
    }

    /// Names the record to compare with. Anyone may send any ID.
    pub(super) const fn id(&self) -> Uuid {
        self.id
    }

    /// Compares with the stored digest in constant time.
    pub(super) fn matches(&self, stored: &[u8]) -> bool {
        self.digest.ct_eq(stored).into()
    }
}

/// Whether somebody pasted a secret, or most of one, where only its ID belongs.
pub(super) fn holds_secret(text: &str) -> bool {
    text.match_indices(PREFIX).any(|(start, prefix)| {
        text.get(start + prefix.len()..start + prefix.len() + UUID_LENGTH)
            .is_some_and(|id| Uuid::parse_str(id).is_ok())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Result, ensure};
    use secrecy::ExposeSecret;

    fn made() -> Result<Generated> {
        generate().map_err(|error| anyhow::anyhow!("{error:?}"))
    }

    #[test]
    fn machine_secret_is_unique_and_its_digest_covers_the_whole_text() -> Result<()> {
        let (first, second) = (made()?, made()?);
        ensure!(first.text.expose_secret() != second.text.expose_secret());
        assert_eq!(first.text.expose_secret().len(), 84);
        assert!(
            first
                .text
                .expose_secret()
                .starts_with(&format!("pms.{}.", first.id))
        );
        let expected: [u8; 32] = Sha256::digest(first.text.expose_secret().as_bytes()).into();
        assert_eq!(first.digest, expected);
        Ok(())
    }

    #[test]
    fn machine_secret_has_one_spelling_and_matches_only_its_digest() -> Result<()> {
        let (secret, other) = (made()?, made()?);
        let text = secret.text.expose_secret();
        let parsed = MachineSecret::parse(text).ok_or_else(|| anyhow::anyhow!("refused"))?;
        assert_eq!(parsed.id(), secret.id);
        assert!(parsed.matches(&secret.digest));
        assert!(!parsed.matches(&other.digest) && !parsed.matches(&[]));
        assert!(!parsed.matches(secret.digest.get(..31).unwrap_or_default()));
        let random = text.rsplit('.').next().unwrap_or_default();
        for wrong in [
            String::new(),
            format!("pcs.{}.{random}", secret.id),
            format!("PMS.{}.{random}", secret.id),
            format!("pms.{}.{random}", secret.id.simple()),
            format!("pms.{}.{random}", secret.id.to_string().to_uppercase()),
            format!("pms.{}.{random}=", secret.id),
            format!("pms.{}.{random}A", secret.id),
            format!("pms.{}.{}", secret.id, &random[1..]),
            format!("pms.{}.{}_", secret.id, &random[..42]),
            format!("pms.{}", secret.id),
            format!("pms.{}.", secret.id),
            format!("{text}.x"),
            format!(" {text}"),
        ] {
            assert!(MachineSecret::parse(&wrong).is_none(), "{wrong}");
        }
        Ok(())
    }

    #[test]
    fn holds_secret_finds_a_pasted_secret_but_not_a_name_or_an_id() -> Result<()> {
        let secret = made()?;
        let text = secret.text.expose_secret();
        assert!(holds_secret(text));
        assert!(holds_secret(&format!("\"{text}\"")));
        assert!(holds_secret(&format!("pms.{}", secret.id)));
        for harmless in ["", "pms.", "pms.é", "collector", &secret.id.to_string()] {
            assert!(!holds_secret(harmless), "{harmless}");
        }
        Ok(())
    }
}
