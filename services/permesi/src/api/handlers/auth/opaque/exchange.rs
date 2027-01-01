//! Shared, encrypted, single-attempt OPAQUE login and reauthentication exchanges.
//!
//! Flow Overview: start seals the library's server transcript under a domain-separated
//! key derived from the OpenBao OPAQUE seed, then inserts it under a hashed random UUID.
//! Finish atomically deletes the row before verifying the proof. PostgreSQL owns time
//! and serializes capacity decisions; no exchange cache or replica affinity exists.
//! AEAD binds identity, password-record revision, purpose, original reauthentication
//! session, issuance/expiry and configured server ID. Database errors fail closed.
//!
//! This is transient protocol state, never a password or a Permesi session token.
//! Ciphertext may survive in PostgreSQL backups/WAL: encryption under a long-lived seed
//! does not promise cryptographic erasure or forward secrecy for archived transcripts.

use crate::api::handlers::auth::Client;
use anyhow::{Context, Result, anyhow};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hmac::{Hmac, Mac};
use jiff::SignedDuration;
use jiff_sqlx::Timestamp;
use opaque_ke::{ServerLogin, ServerSetup};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use secrecy::{ExposeSecret, SecretBox, SecretSlice, zeroize::Zeroizing};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction, postgres::PgRow};
use std::time::Duration;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::super::{activity, state::OpaqueSuite};

const KEY_LABEL: &[u8] = b"permesi/opaque-exchange/encryption-key/v2";
const SIGNUP_BINDING_LABEL: &[u8] = b"permesi/signup-binding/mac-key/v1";
const SIGNUP_DECOY_LABEL: &[u8] = b"permesi/signup-decoy/mac-key/v1";
const SIGNUP_TICKET_LABEL: &[u8] = b"permesi/signup-ticket/mac-key/v1";
const PUZZLE_LABEL: &[u8] = b"permesi/human-check-puzzle/mac-key/v1";
const KNOWN_BROWSER_LABEL: &[u8] = b"permesi/known-browser/mac-key/v1";
const PASSWORD_MARK_LABEL: &[u8] = b"permesi/known-browser/password-mark/v1";

/// Server-derived normalized account and dispatch-validated admission/deadline policy.
pub(in crate::api::handlers::auth) struct Admission<'a> {
    pub subject: &'a str,
    pub policy: &'a super::super::operations::OperationsConfig,
    pub timeout_ms: i64,
    /// Trusted client address, recorded only for logins.
    pub client: &'a Client,
}

/// Server-derived identity and the exact registered credential used at start.
pub(in crate::api::handlers::auth) struct ExchangeIdentity {
    pub(in crate::api::handlers::auth) user_id: Uuid,
    pub(in crate::api::handlers::auth) credential_hash: [u8; 32],
}

/// Login cannot elevate a session; reauthentication belongs to one verified full session.
#[derive(Clone, Copy)]
pub(in crate::api::handlers::auth) enum ExchangePurpose {
    Login,
    Reauthenticate {
        user_id: Uuid,
        session_hash: [u8; 32],
    },
}

impl ExchangePurpose {
    /// Stable database discriminator; never selected from a browser field.
    fn name(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Reauthenticate { .. } => "reauth",
        }
    }

    /// Store only the verified session's hash for session-specific elevation.
    fn session_hash(self) -> Option<[u8; 32]> {
        match self {
            Self::Login => None,
            Self::Reauthenticate { session_hash, .. } => Some(session_hash),
        }
    }
}

/// Decrypted library state cannot be logged or serialized by an HTTP DTO.
pub(in crate::api::handlers::auth) struct OpaqueLoginState {
    pub(in crate::api::handlers::auth) state: ServerLogin<OpaqueSuite>,
    /// AEAD-authenticated database creation time, checked against the account containment cutoff.
    pub(in crate::api::handlers::auth) created_at: Timestamp,
    /// Database time from before the proof of the password is checked.
    pub(in crate::api::handlers::auth) taken_at: Timestamp,
    pub(in crate::api::handlers::auth) identity: Option<ExchangeIdentity>,
    /// Attempt to clear once the password is proven. Outside the AEAD: it selects a counter,
    /// never an identity or authority.
    pub(in crate::api::handlers::auth) activity: Option<Uuid>,
}

/// Shared cryptographic setup and limits; pending exchanges live exclusively in PostgreSQL.
pub struct OpaqueState {
    server_setup: ServerSetup<OpaqueSuite>,
    server_id: Vec<u8>,
    storage_seed: SecretBox<[u8; 32]>,
    login_ttl: Duration,
    max_pending_logins: usize,
}

struct ExchangeRow {
    subject_tag: Option<Vec<u8>>,
    id_hash: Vec<u8>,
    purpose: String,
    user_id: Option<Uuid>,
    credential_hash: Option<Vec<u8>>,
    session_hash: Option<Vec<u8>>,
    sealed_state: Vec<u8>,
    created_at: Timestamp,
    expires_at: Timestamp,
    valid: bool,
    activity_id: Option<Uuid>,
}

impl ExchangeRow {
    /// Decode the consumed snapshot without panicking or exposing stored state in errors.
    fn from_row(row: &PgRow) -> Result<Self> {
        Ok(Self {
            subject_tag: row.try_get("subject_tag")?,
            id_hash: row.try_get("id_hash")?,
            purpose: row.try_get("purpose")?,
            user_id: row.try_get("user_id")?,
            credential_hash: row.try_get("credential_hash")?,
            session_hash: row.try_get("session_hash")?,
            sealed_state: row.try_get("sealed_state")?,
            created_at: row.try_get("created_at")?,
            expires_at: row.try_get("expires_at")?,
            valid: row.try_get("valid")?,
            activity_id: row.try_get("activity_id")?,
        })
    }
}

impl OpaqueState {
    /// Build deterministic setup for replicas sharing the OpenBao seed and server ID.
    /// The configured capacity is global across login and reauthentication exchanges.
    #[must_use]
    pub fn from_seed(
        seed: [u8; 32],
        server_id: String,
        login_ttl: Duration,
        max_pending_logins: usize,
    ) -> Self {
        let mut rng = ChaCha20Rng::from_seed(seed);
        Self {
            server_setup: ServerSetup::new(&mut rng),
            server_id: server_id.into_bytes(),
            storage_seed: SecretBox::new(Box::new(seed)),
            login_ttl,
            max_pending_logins,
        }
    }

    /// Setup contains server secret material and stays within the trusted protocol handlers.
    pub(in crate::api::handlers::auth) fn server_setup(&self) -> &ServerSetup<OpaqueSuite> {
        &self.server_setup
    }

    /// Identifier is bound into both the OPAQUE transcript and stored-state authentication.
    pub(in crate::api::handlers::auth) fn server_id(&self) -> &[u8] {
        &self.server_id
    }

    /// Expose configured expiration for tests without revealing secret setup material.
    #[cfg(test)]
    pub(in crate::api::handlers::auth) fn login_ttl(&self) -> Duration {
        self.login_ttl
    }

    /// Derive an independent AEAD key; fixed-size secret key material is zeroized on drop.
    fn cipher(&self) -> Result<XChaCha20Poly1305> {
        let mut mac =
            <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(self.storage_seed.expose_secret())
                .map_err(|_| anyhow!("OPAQUE state key derivation failed"))?;
        mac.update(KEY_LABEL);
        let key = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));
        XChaCha20Poly1305::new_from_slice(key.as_ref())
            .map_err(|_| anyhow!("OPAQUE state key initialization failed"))
    }

    /// Computes the signup binding: a MAC over the pending account and the exact
    /// registration record it holds, under a key derived from the shared seed.
    ///
    /// Signup hands this value to the registering browser as a cookie, and email
    /// verification activates the account only when the same value comes back. A
    /// verification link therefore cannot activate a password registered from another
    /// browser, and replacing the record invalidates the earlier binding. Every replica
    /// derives the same value, so nothing is stored.
    pub(in crate::api::handlers::auth) fn signup_binding(
        &self,
        user: Uuid,
        record: &[u8],
    ) -> Result<[u8; 32]> {
        let mut mac = self.cookie_mac(SIGNUP_BINDING_LABEL)?;
        mac.update(user.as_bytes());
        mac.update(record);
        Ok(mac.finalize().into_bytes().into())
    }

    /// Value shaped like a binding, for a signup that leaves no pending record. Like a binding
    /// it is the same for the same upload; a random one would tell a visitor who signs up twice
    /// that the address is taken. Its own key keeps it from ever matching a binding.
    pub(in crate::api::handlers::auth) fn signup_decoy(
        &self,
        email: &str,
        record: &[u8],
    ) -> Result<[u8; 32]> {
        let mut mac = self.cookie_mac(SIGNUP_DECOY_LABEL)?;
        mac.update(&Sha256::digest(record));
        mac.update(email.as_bytes());
        Ok(mac.finalize().into_bytes().into())
    }

    /// Ticket for the finish of a signup whose start for `email` was accepted, good until
    /// `expires` in Unix seconds. It proves nothing about the mailbox and signs nobody in.
    pub(in crate::api::handlers::auth) fn signup_ticket(
        &self,
        email: &str,
        expires: u64,
    ) -> Result<String> {
        let expires = expires.to_be_bytes();
        let tag = self.signup_ticket_mac(expires, email)?.finalize();
        let ticket = [expires.as_slice(), &tag.into_bytes()].concat();
        Ok(URL_SAFE_NO_PAD.encode(ticket))
    }

    /// Whether this server issued `ticket` for `email` and it has not expired at `now`. The tag
    /// is compared in constant time.
    pub(in crate::api::handlers::auth) fn accepts_signup_ticket(
        &self,
        email: &str,
        ticket: &str,
        now: u64,
    ) -> bool {
        let mut bytes = [0; 40];
        if URL_SAFE_NO_PAD.decode_slice(ticket, &mut bytes) != Ok(40) {
            return false;
        }
        bytes.split_first_chunk().is_some_and(|(expires, tag)| {
            u64::from_be_bytes(*expires) > now
                && self
                    .signup_ticket_mac(*expires, email)
                    .is_ok_and(|mac| mac.verify_slice(tag).is_ok())
        })
    }

    /// The expiry has a fixed length, so the email that follows cannot be shifted into it.
    fn signup_ticket_mac(&self, expires: [u8; 8], email: &str) -> Result<Hmac<Sha256>> {
        let mut mac = self.cookie_mac(SIGNUP_TICKET_LABEL)?;
        mac.update(&expires);
        mac.update(email.as_bytes());
        Ok(mac)
    }

    /// Tag of a puzzle of the human check: `signed` has a fixed length, so the form that follows
    /// it cannot be shifted into it.
    pub(in crate::api::handlers::auth) fn puzzle_tag(
        &self,
        signed: &[u8; 25],
        action: &str,
    ) -> Result<[u8; 32]> {
        Ok(self
            .puzzle_mac(signed, action)?
            .finalize()
            .into_bytes()
            .into())
    }

    /// Whether this installation made the puzzle for this form. Compared in constant time.
    pub(in crate::api::handlers::auth) fn accepts_puzzle_tag(
        &self,
        signed: &[u8; 25],
        action: &str,
        tag: &[u8],
    ) -> bool {
        self.puzzle_mac(signed, action)
            .is_ok_and(|mac| mac.verify_slice(tag).is_ok())
    }

    fn puzzle_mac(&self, signed: &[u8; 25], action: &str) -> Result<Hmac<Sha256>> {
        let mut mac = self.cookie_mac(PUZZLE_LABEL)?;
        mac.update(signed);
        mac.update(action.as_bytes());
        Ok(mac)
    }

    /// Tag of a known-browser token: `signed` has a fixed length, so the email that follows it
    /// cannot be shifted into it. Under its own key, it authenticates nothing else.
    pub(in crate::api::handlers::auth) fn known_browser_tag(
        &self,
        signed: &[u8],
        email: &str,
    ) -> Result<[u8; 32]> {
        Ok(self
            .known_browser_mac(signed, email)?
            .finalize()
            .into_bytes()
            .into())
    }

    /// Changes whenever the password does, without telling anything about it or the record.
    pub(in crate::api::handlers::auth) fn password_mark(&self, record: &[u8]) -> Result<[u8; 16]> {
        let mut mac = self.cookie_mac(PASSWORD_MARK_LABEL)?;
        mac.update(record);
        let tag: [u8; 32] = mac.finalize().into_bytes().into();
        tag.first_chunk().copied().context("mark length")
    }

    /// Whether this server issued `tag`, compared in constant time. It says only that the
    /// browser signed in before and authorizes nothing.
    pub(in crate::api::handlers::auth) fn is_known_browser_tag(
        &self,
        signed: &[u8],
        email: &str,
        tag: &[u8],
    ) -> bool {
        self.known_browser_mac(signed, email)
            .is_ok_and(|mac| mac.verify_slice(tag).is_ok())
    }

    fn known_browser_mac(&self, signed: &[u8], email: &str) -> Result<Hmac<Sha256>> {
        let mut mac = self.cookie_mac(KNOWN_BROWSER_LABEL)?;
        mac.update(signed);
        mac.update(email.as_bytes());
        Ok(mac)
    }

    /// A MAC under a key for one purpose, derived from the seed all replicas share.
    fn cookie_mac(&self, label: &[u8]) -> Result<Hmac<Sha256>> {
        let mut derive =
            <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(self.storage_seed.expose_secret())
                .map_err(|_| anyhow!("cookie key derivation failed"))?;
        derive.update(label);
        let key = Zeroizing::new(<[u8; 32]>::from(derive.finalize().into_bytes()));
        <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key.as_ref())
            .map_err(|_| anyhow!("cookie key initialization failed"))
    }

    /// Bind the complete database snapshot and configured protocol identity into AEAD.
    fn aad(&self, row: &ExchangeRow) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            KEY_LABEL,
            &row.id_hash,
            &row.purpose,
            row.user_id,
            &row.credential_hash,
            &row.session_hash,
            &row.subject_tag,
            row.created_at.to_jiff().as_microsecond(),
            row.expires_at.to_jiff().as_microsecond(),
            &self.server_id,
        ))?)
    }

    /// Prune expired rows and serialize the global capacity check with insertion. A login
    /// start at the ceiling makes room by dropping the oldest unfinished login.
    /// A login start is counted in sign-in activity by the same transaction, with one statement
    /// for known and unknown accounts.
    /// Returns `None` only when the subject holds too many exchanges already, or
    /// when all places for reauthentication are taken; storage/crypto failures are errors.
    pub(in crate::api::handlers::auth) async fn store_login_state(
        &self,
        pool: &PgPool,
        state: ServerLogin<OpaqueSuite>,
        identity: Option<ExchangeIdentity>,
        purpose: ExchangePurpose,
        admission: Admission<'_>,
    ) -> Result<Option<Uuid>> {
        let mut observation = super::super::operations::Observation::new(purpose.name(), "start");
        let ttl = i64::try_from(self.login_ttl.as_secs()).context("invalid OPAQUE exchange TTL")?;
        let maximum =
            i64::try_from(self.max_pending_logins).context("invalid OPAQUE exchange capacity")?;
        if !(1..=3600).contains(&ttl) || maximum <= 0 {
            return Err(anyhow!("invalid OPAQUE exchange limits"));
        }
        let mut tx = begin(pool, admission.timeout_ms).await?;
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('permesi:opaque-exchanges:v1',0))",
        )
        .execute(&mut *tx)
        .await?;
        let subject =
            super::super::rate_limit::SubjectKey::derive(self.storage_seed.expose_secret())?
                .tag(&format!("pending:{}:{}", purpose.name(), admission.subject))
                .context("admission key unavailable")?;
        let flow_limit = match purpose {
            ExchangePurpose::Login => admission.policy.login_limit,
            ExchangePurpose::Reauthenticate { .. } => admission.policy.reauth_limit,
        };
        let (count, subject_count): (i64,i64) = sqlx::query_as("SELECT COUNT(*),COUNT(*) FILTER (WHERE subject_tag=$2) FROM opaque_exchanges WHERE purpose=$1 AND expires_at>statement_timestamp()")
            .bind(purpose.name()).bind(subject.as_slice())
            .fetch_one(&mut *tx)
            .await?;
        // Strangers can fill the table with sign-ins they never finish, so a full one drops its
        // oldest instead of refusing everybody: people finish in seconds, long before their row
        // is the oldest. Reauthentication needs a session and stays refused.
        let ceiling = maximum.min(flow_limit);
        let full = count >= ceiling;
        let makes_room = matches!(purpose, ExchangePurpose::Login);
        if subject_count >= admission.policy.subject_limit || (full && !makes_room) {
            tx.commit().await?;
            observation.outcome = "capacity";
            return Ok(None);
        }
        let activity_id = match purpose {
            ExchangePurpose::Login => Some(
                activity::count_unsuccessful(
                    &mut tx,
                    identity.as_ref().map(|value| value.user_id),
                    activity::Attempt::new(activity::Method::Password, admission.client),
                    activity::Unsuccessful::Incomplete,
                )
                .await?,
            ),
            ExchangePurpose::Reauthenticate { .. } => None,
        };
        let id = Uuid::new_v4();
        let created_at: Timestamp = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await?;
        let mut row = ExchangeRow {
            subject_tag: Some(subject.to_vec()),
            id_hash: hash_id(id).to_vec(),
            purpose: purpose.name().to_owned(),
            user_id: identity.as_ref().map(|value| value.user_id),
            credential_hash: identity.map(|value| value.credential_hash.to_vec()),
            session_hash: purpose.session_hash().map(|value| value.to_vec()),
            sealed_state: Vec::new(),
            created_at,
            expires_at: created_at
                .to_jiff()
                .checked_add(SignedDuration::from_secs(ttl))?
                .into(),
            valid: true,
            activity_id,
        };
        let plaintext = Zeroizing::new(state.serialize());
        let mut nonce_bytes = [0u8; 24];
        getrandom::fill(&mut nonce_bytes)?;
        let ciphertext = self
            .cipher()?
            .encrypt(
                &XNonce::from(nonce_bytes),
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &self.aad(&row)?,
                },
            )
            .map_err(|_| anyhow!("OPAQUE state encryption failed"))?;
        row.sealed_state.extend_from_slice(&nonce_bytes);
        row.sealed_state.extend_from_slice(&ciphertext);
        sqlx::query("INSERT INTO opaque_exchanges (id_hash,purpose,user_id,credential_hash,session_hash,sealed_state,created_at,expires_at,subject_tag,activity_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
            .bind(row.id_hash).bind(row.purpose).bind(row.user_id).bind(row.credential_hash).bind(row.session_hash).bind(row.sealed_state).bind(row.created_at).bind(row.expires_at).bind(row.subject_tag).bind(row.activity_id).execute(&mut *tx).await?;
        // The insert has locked the account and session, as deleting them does first. Removing
        // other rows before it would take these locks the other way round and could deadlock.
        sqlx::query("DELETE FROM opaque_exchanges WHERE expires_at <= statement_timestamp()")
            .execute(&mut *tx)
            .await?;
        let displaced = if full {
            displace_oldest_logins(&mut tx, id, ceiling).await?
        } else {
            0
        };
        tx.commit().await?;
        observation.outcome = if displaced > 0 {
            "displaced"
        } else {
            "success"
        };
        Ok(Some(id))
    }

    /// Atomically consume before proof verification, including rejected purpose/session attempts.
    /// Concurrent callers have at most one row; expired or tampered state is unauthorized.
    pub(in crate::api::handlers::auth) async fn take_login_state(
        &self,
        pool: &PgPool,
        id: Uuid,
        purpose: ExchangePurpose,
        timeout_ms: i64,
    ) -> Result<Option<OpaqueLoginState>> {
        let mut observation = super::super::operations::Observation::new(purpose.name(), "finish");
        let mut tx = begin(pool, timeout_ms).await?;
        let row = sqlx::query("DELETE FROM opaque_exchanges WHERE id_hash=$1 RETURNING *,NOW() AS taken_at,expires_at>clock_timestamp() AS valid").bind(hash_id(id).as_slice()).fetch_optional(&mut *tx).await?;
        tx.commit().await?;
        observation.outcome = "invalid";
        let Some(row) = row else {
            return Ok(None);
        };
        let taken_at = row.try_get("taken_at")?;
        let row = ExchangeRow::from_row(&row)?;
        if !row.valid || row.purpose != purpose.name() {
            return Ok(None);
        }
        if let ExchangePurpose::Reauthenticate {
            user_id,
            session_hash,
        } = purpose
            && (row.user_id != Some(user_id)
                || !bool::from(
                    row.session_hash
                        .as_deref()
                        .unwrap_or_default()
                        .ct_eq(&session_hash),
                ))
        {
            return Ok(None);
        }
        let Some((nonce, ciphertext)) = row.sealed_state.split_first_chunk::<24>() else {
            return Ok(None);
        };
        let plaintext = match self.cipher()?.decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad: &self.aad(&row)?,
            },
        ) {
            Ok(value) => SecretSlice::from(value),
            Err(_) => return Ok(None),
        };
        let Ok(state) = ServerLogin::<OpaqueSuite>::deserialize(plaintext.expose_secret()) else {
            return Ok(None);
        };
        let canonical = Zeroizing::new(state.serialize());
        if canonical.len() != plaintext.expose_secret().len() {
            return Ok(None);
        }
        let identity = match (row.user_id, row.credential_hash) {
            (Some(user_id), Some(hash)) => Some(ExchangeIdentity {
                user_id,
                credential_hash: hash
                    .try_into()
                    .map_err(|_| anyhow!("invalid OPAQUE identity binding"))?,
            }),
            (None, None) => None,
            _ => return Ok(None),
        };
        observation.outcome = "success";
        Ok(Some(OpaqueLoginState {
            state,
            identity,
            created_at: row.created_at,
            taken_at,
            activity: row.activity_id,
        }))
    }
}

/// Hash the unguessable external reference; plaintext login IDs never enter storage.
pub(in crate::api::handlers::auth) fn hash_id(id: Uuid) -> [u8; 32] {
    Sha256::digest(id.as_bytes()).into()
}

/// Prevent credential/status mutations racing successful session issuance or elevation.
/// The authenticated proof timestamp must also follow the current account containment cutoff.
/// Hold the returned transaction through the session write, then commit. Failed bindings
/// return no guard; callers must never issue authority without one.
/// Serialize identity writers up front so concurrent login-history updates cannot upgrade shared locks.
pub(in crate::api::handlers::auth) async fn lock_identity<'a>(
    pool: &'a PgPool,
    identity: &ExchangeIdentity,
    created_at: Timestamp,
    timeout_ms: i64,
) -> Result<Option<Transaction<'a, Postgres>>> {
    let mut tx = super::super::operations::begin_issuance(pool, timeout_ms).await?;
    let record: Option<Option<Vec<u8>>> = sqlx::query_scalar(
        "SELECT opaque_registration_record FROM users WHERE id=$1 AND status='active' AND authentication_not_before<$2
             AND own_sign_in_allowed(id) FOR NO KEY UPDATE",
    )
    .bind(identity.user_id)
    .bind(created_at)
    .fetch_optional(&mut *tx)
    .await?;
    let valid = record.flatten().is_some_and(|record| {
        bool::from(<[u8; 32]>::from(Sha256::digest(&record)).ct_eq(&identity.credential_hash))
    });
    if !valid {
        tx.rollback().await?;
        return Ok(None);
    }
    Ok(Some(tx))
}

/// Apply transaction-local deadlines before any contended operation; invalid limits fail closed.
async fn begin(pool: &PgPool, timeout_ms: i64) -> Result<Transaction<'_, Postgres>> {
    super::super::operations::begin(pool, timeout_ms).await
}

/// Drops the unfinished logins that expire first, as many as are over `ceiling`, but never `new`.
/// The same statement counts them: a sign-in may have finished since the caller counted, and then
/// nobody has to go.
/// Call it after inserting `new`: the insert locks the account first, as deleting an account does.
/// The plain delete waits for a sign-in that is finishing right now, so the ceiling holds however
/// that ends, and it needs no right the runtime role lacks.
async fn displace_oldest_logins(
    connection: &mut sqlx::PgConnection,
    new: Uuid,
    ceiling: i64,
) -> Result<u64> {
    Ok(sqlx::query(
        "DELETE FROM opaque_exchanges WHERE id_hash IN (
             SELECT id_hash FROM opaque_exchanges WHERE purpose='login' AND id_hash<>$1
             ORDER BY expires_at LIMIT GREATEST(0,
                 (SELECT COUNT(*) FROM opaque_exchanges WHERE purpose='login')-$2))",
    )
    .bind(hash_id(new).as_slice())
    .bind(ceiling)
    .execute(connection)
    .await?
    .rows_affected())
}
