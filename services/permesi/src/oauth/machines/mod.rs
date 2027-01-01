//! Machines: programs that an application lets in under their own identity and never for a person.
//!
//! A machine belongs to one application and has its own table, secrets, permissions and receipts.
//! It is not a kind of OAuth client and not an account, so nothing that looks for people, clients
//! or consents can find one, and no caller has to remember to leave them out.
//!
//! Flow Overview:
//! 1) An operator adds a machine with a name and permissions of its application and sees its
//!    secret once. Protocol scopes such as `openid` are about people and can't be given.
//! 2) A new secret leaves the old one valid for a while, so a program can change without a gap.
//!    Two are valid at most.
//! 3) The program sends its secret to `/token` and gets a token for a few minutes; see [`grant`].
//! 4) Stopping, deleting, ending a secret and taking a permission away work at once and need no
//!    recent sign-in. A stopped machine has no secret that comes back when it starts again.
//!
//! Adding a machine first takes an advisory lock of the application, so that the limit holds.
//! Lock order: the advisory lock of the machine, then its application, the machine, the operator,
//! the permissions of the application, and last what hangs on the machine.
//!
//! Security boundary: secrets are 256 random bits that this server makes, so their SHA-256 is
//! enough. They never use the storage or the checks of client secrets, which are slow on purpose,
//! and this module imports nothing from there.

pub(crate) mod grant;
pub(crate) mod manage;
mod secret;

use anyhow::{Result, ensure};
use jiff_sqlx::Timestamp;
use secrecy::SecretString;
use sqlx::{FromRow, Row, postgres::PgRow};
use uuid::Uuid;

use super::{ValidationError, service};

/// The most machines of one application that are not deleted, stopped ones included. It only refuses
/// new ones: after it was lowered, the machines that exist keep working.
#[derive(Clone, Copy, Debug)]
pub struct MaxMachines(i64);

impl MaxMachines {
    /// Deleting the application ends all of its machines in one transaction, which has to stay far
    /// below the deadline of a change.
    pub(crate) const HIGHEST: i64 = 25_000;

    /// # Errors
    /// Refuses a number outside 1 to 25,000.
    pub fn new(machines: i64) -> Result<Self> {
        ensure!(
            (1..=Self::HIGHEST).contains(&machines),
            "--max-machines-per-application must be between 1 and {}",
            Self::HIGHEST
        );
        Ok(Self(machines))
    }

    /// Whether an application with so many machines gets another one.
    const fn allows_one_more(self, machines: i64) -> bool {
        machines < self.0
    }
}

#[cfg(test)]
impl Default for MaxMachines {
    fn default() -> Self {
        Self(5_000)
    }
}

/// The subject of a machine in its tokens, which no account can have.
pub(crate) fn subject(machine: Uuid) -> String {
    format!("machine_{machine}")
}

/// A machine without anything secret.
#[derive(Debug)]
pub(crate) struct Machine {
    /// Also the `client_id` that the program sends.
    pub id: Uuid,
    pub name: String,
    pub scopes: Vec<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub disabled_at: Option<Timestamp>,
    /// The latest recorded use of any of its secrets. Records are kept for 30 days.
    pub last_used_at: Option<Timestamp>,
}

impl FromRow<'_, PgRow> for Machine {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            scopes: row.try_get("scopes")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
            disabled_at: row.try_get("disabled_at")?,
            last_used_at: row.try_get("last_used_at")?,
        })
    }
}

/// What is known about a secret of a machine; neither the secret nor its hash.
#[derive(Debug)]
pub(crate) struct SecretRecord {
    pub id: Uuid,
    pub created_at: Timestamp,
    /// When it stops working because a newer one took its place.
    pub expires_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
    pub last_used_at: Option<Timestamp>,
}

impl FromRow<'_, PgRow> for SecretRecord {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            created_at: row.try_get("created_at")?,
            expires_at: row.try_get("expires_at")?,
            revoked_at: row.try_get("revoked_at")?,
            last_used_at: row.try_get("last_used_at")?,
        })
    }
}

/// A network that used a secret.
#[derive(Debug)]
pub(crate) struct SeenFrom {
    pub secret_id: Uuid,
    /// `None` when the address was not known.
    pub network: Option<String>,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub times: i64,
}

impl FromRow<'_, PgRow> for SeenFrom {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            secret_id: row.try_get("secret_id")?,
            network: row.try_get("network")?,
            first_seen: row.try_get("first_seen")?,
            last_seen: row.try_get("last_seen")?,
            times: row.try_get("times")?,
        })
    }
}

/// A new secret, readable only in the answer that creates it.
pub(crate) struct NewSecret {
    pub record: SecretRecord,
    pub text: SecretString,
}

/// Why a change of a machine was refused.
#[derive(Debug)]
pub(crate) enum Error {
    Service(service::Error),
    /// Clients through which people sign in have these permissions too, and the request does not
    /// say that this is meant.
    SharedWithPeople(Vec<String>),
    /// The machine has other scopes than the operator saw.
    ScopesChanged,
    /// The current secret is not the one that the operator saw.
    SecretChanged,
    TwoValidSecrets,
    Stopped,
    /// The application has [`MaxMachines`] already.
    Limit,
}

impl From<service::Error> for Error {
    fn from(error: service::Error) -> Self {
        Self::Service(error)
    }
}

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        Self::Service(error.into())
    }
}

impl From<ValidationError> for Error {
    fn from(error: ValidationError) -> Self {
        Self::Service(error.into())
    }
}
