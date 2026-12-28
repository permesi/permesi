//! A delivery envelope is authenticated against immutable SQL metadata. Database-only readers
//! cannot obtain a link; holders of both the key ring and SQL contents can. Erasing a row
//! does not erase historical ciphertext from backups or WAL.
use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret as _, SecretBox};
use std::collections::BTreeMap;
use uuid::Uuid;

/// The SQL envelope holds 8 KiB including version, `XChaCha` nonce and authentication tag.
pub(crate) const MAX_LINK_BYTES: usize = 8192 - 1 - 24 - 16;

/// The workload reads one independent key ring at startup; material is never formatted.
pub(crate) struct KeyRing {
    active: String,
    keys: BTreeMap<String, SecretBox<[u8; 32]>>,
}
impl std::fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyRing([redacted])")
    }
}
/// The versioned envelope binds the recipient, exact authority, expiry, and stable Message-ID.
pub(crate) struct Identity {
    pub purpose: Purpose,
    pub id: Uuid,
    pub user: Uuid,
    pub revision: Uuid,
    pub verifier: Uuid,
    pub recipient: String,
    pub deadline_us: i64,
    pub message_id: String,
}
/// The purpose authenticates the envelope and selects its only allowed template.
#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) enum Purpose {
    Verification,
    PasswordReset,
    /// Tells the owner of an account what changed. It proves nothing and carries no token.
    SecurityNotice,
}
impl Purpose {
    /// Every purpose; each has its own sender and its own series of metrics.
    pub(crate) const ALL: [Self; 3] = [
        Self::Verification,
        Self::PasswordReset,
        Self::SecurityNotice,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Verification => "verify_email",
            Self::PasswordReset => "password_reset",
            Self::SecurityNotice => "security_notice",
        }
    }
}
impl Identity {
    fn aad(&self, kid: &str) -> Result<Vec<u8>> {
        let mut bytes = b"permesi:email:v1".to_vec();
        for field in [
            self.id.as_bytes().as_slice(),
            self.purpose.name().as_bytes(),
            self.user.as_bytes(),
            self.revision.as_bytes(),
            self.verifier.as_bytes(),
            self.recipient.as_bytes(),
            &self.deadline_us.to_be_bytes(),
            self.message_id.as_bytes(),
            kid.as_bytes(),
        ] {
            bytes.extend(u32::try_from(field.len())?.to_be_bytes());
            bytes.extend_from_slice(field);
        }
        Ok(bytes)
    }
}
impl KeyRing {
    #[cfg(test)]
    pub(crate) fn fixture() -> Self {
        Self {
            active: "fixture".to_owned(),
            keys: BTreeMap::from([("fixture".to_owned(), SecretBox::new(Box::new([42u8; 32])))]),
        }
    }
    /// Validate all reader keys, not just the writer: a restart must not strand older jobs.
    pub(crate) fn parse(record: &serde_json::Value) -> Result<Self> {
        let active = record["active_kid"]
            .as_str()
            .context("missing email writer key id")?;
        let map = record["keys"].as_object().context("missing email keys")?;
        ensure!((1..=32).contains(&map.len()), "invalid email key ring size");
        let mut keys = BTreeMap::new();
        for (id, value) in map {
            ensure!(
                (1..=64).contains(&id.len())
                    && id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
                "invalid email key identifier"
            );
            let raw = Zeroizing::new(
                STANDARD
                    .decode(value.as_str().context("invalid email key")?)
                    .map_err(|_| anyhow!("invalid email key"))?,
            );
            let key = <[u8; 32]>::try_from(raw.as_slice()).context("invalid email key length")?;
            keys.insert(id.clone(), SecretBox::new(Box::new(key)));
        }
        ensure!(keys.contains_key(active), "missing active email key");
        Ok(Self {
            active: active.to_owned(),
            keys,
        })
    }
    pub(super) fn contains(&self, kid: &str) -> bool {
        self.keys.contains_key(kid)
    }
    fn cipher(&self, kid: &str) -> Result<XChaCha20Poly1305> {
        let key = self.keys.get(kid).context("email reader key unavailable")?;
        Ok(XChaCha20Poly1305::new(key.expose_secret().into()))
    }
    /// A new random nonce per job; SQL receives only this bound, versioned ciphertext.
    pub(crate) fn seal(&self, identity: &Identity, link: &str) -> Result<(&str, Vec<u8>)> {
        ensure!(
            (1..=MAX_LINK_BYTES).contains(&link.len()),
            "invalid verification link length"
        );
        let mut nonce = [0u8; 24];
        getrandom::fill(&mut nonce)?;
        let data = self
            .cipher(&self.active)?
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: link.as_bytes(),
                    aad: &identity.aad(&self.active)?,
                },
            )
            .map_err(|_| anyhow!("email seal failed"))?;
        let mut result = vec![1];
        result.extend(nonce);
        result.extend(data);
        Ok((&self.active, result))
    }
    /// Invalid authentication never yields a sendable message; no provider-controlled text is used.
    pub(super) fn open(&self, identity: &Identity, kid: &str, blob: &[u8]) -> Result<String> {
        ensure!(
            (42..=8192).contains(&blob.len()) && blob.first() == Some(&1),
            "invalid email envelope"
        );
        let (nonce, ct) = blob
            .get(1..)
            .context("invalid email envelope")?
            .split_first_chunk::<24>()
            .context("invalid email envelope")?;
        let clear = self
            .cipher(kid)?
            .decrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: ct,
                    aad: &identity.aad(kid)?,
                },
            )
            .map_err(|_| anyhow!("email envelope authentication failed"))?;
        String::from_utf8(clear).map_err(|_| anyhow!("invalid email link"))
    }
}
