//! Tokens that a machine asks for itself with its own secret (RFC 6749, 4.4).
//!
//! Flow Overview:
//! 1) [`prove`] finds the secret by the IDs of machine and secret and compares its digest.
//! 2) [`sign`] checks the permissions asked for and signs. No database connection is held while
//!    `OpenBao` works, unlike for people, because there is no code to use up.
//! 3) [`Signed::record`] locks everything the token depends on, checks it all again and stores a
//!    receipt. This step decides: after a stop, the end of a secret, a pause or a permission taken
//!    away was answered, no new token can come, and a token that lost this race is thrown away.
//! 4) Only [`Pending::commit`] hands the token out. Where the secret was used is noted afterwards
//!    and never stands in the way.
//!
//! Lock order: as in the parent module, with the secret and then the permissions after the machine.
//!
//! Security boundary: every refusal of a secret looks the same to the caller. The log names the
//! machine and the reason, never the secret. A machine is no person, so nothing here reads or
//! writes a record of people, consents or clients.

use getrandom::fill;
use jiff::SignedDuration;
use jiff_sqlx::Timestamp;
use secrecy::{ExposeSecret as _, SecretString};
use serde::Serialize;
use service_utils::{counters::Series, database};
use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, Postgres, Row as _, Transaction, types::ipnetwork::IpNetwork};
use std::{net::IpAddr, time::Duration};
use uuid::Uuid;

use super::{secret::MachineSecret, subject};
use crate::oauth::{
    client::AuthMethod,
    locking,
    oidc::{MAX_ACCESS_JWT_BYTES, OAuthState},
    scope::OAuthScope,
    tokens::{PRINCIPAL_MACHINE, TokenError, TokenResponse},
};

/// Token requests of machines by how they ended.
pub(crate) static MACHINE_TOKENS: Series<1> = Series::counter("machine_tokens_total", ["result"]);

/// Every value of the label, so that all are there from the start.
pub(crate) const RESULTS: [&str; 7] = [
    "issued",
    "invalid_client",
    "revoked_secret",
    "wrong_method",
    "invalid_scope",
    "limited",
    "unavailable",
];

/// Counts how a request of a machine ended. A malformed one is only an HTTP status.
pub(crate) fn count(result: Result<(), TokenError>) {
    let label = match result {
        Ok(()) => "issued",
        Err(TokenError::RevokedSecret) => "revoked_secret",
        Err(TokenError::InvalidClient) => "invalid_client",
        Err(TokenError::UnauthorizedClient) => "wrong_method",
        Err(TokenError::InvalidScope) => "invalid_scope",
        Err(TokenError::Limited(_)) => "limited",
        Err(TokenError::Unavailable) => "unavailable",
        Err(_) => return,
    };
    MACHINE_TOKENS.count([label]);
}

/// Stops of the tests, before the locks are taken and while all of them are held.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Stops {
    pub before_record: Option<tokio::sync::Barrier>,
    pub while_locked: Option<tokio::sync::Barrier>,
}

#[cfg(test)]
async fn stop(barrier: Option<&tokio::sync::Barrier>) {
    if let Some(barrier) = barrier {
        // Once to say that it is here, and once to go on.
        barrier.wait().await;
        barrier.wait().await;
    }
}

/// Which machine proved itself with which secret. It holds no lock, so it is only good for the
/// budget and for what [`Signed::record`] checks again.
pub(crate) struct Proof {
    machine: Uuid,
    secret: Uuid,
    application: Uuid,
    audience: String,
}

impl Proof {
    pub(crate) const fn machine(&self) -> Uuid {
        self.machine
    }
}

/// Finds out whether `supplied` is a secret of this machine that works now.
pub(crate) async fn prove(
    pool: &PgPool,
    machine: Uuid,
    supplied: &SecretString,
) -> Result<Proof, TokenError> {
    let secret = MachineSecret::parse(supplied.expose_secret()).ok_or(TokenError::InvalidClient)?;
    let row = sqlx::query(
        "SELECT s.secret_hash,s.revoked_at IS NOT NULL AS revoked,
                coalesce(s.expires_at<=clock_timestamp(),FALSE) AS run_out,
                m.disabled_at IS NOT NULL AS stopped,m.deleted_at IS NOT NULL AS deleted,
                a.disabled_at IS NOT NULL OR a.deleted_at IS NOT NULL AS paused,
                m.auth_method=$3 AS uses_secrets,
                a.id AS application_id,a.audience
         FROM application_machines m
         JOIN applications a ON a.id=m.application_id
         LEFT JOIN application_machine_secrets s ON s.machine_id=m.id AND s.id=$2
         WHERE m.id=$1",
    )
    .bind(machine)
    .bind(secret.id())
    .bind(AuthMethod::ClientSecretBasic.as_str())
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Err(TokenError::InvalidClient);
    };
    let stored: Option<Vec<u8>> = row.try_get("secret_hash")?;
    // A newer version may have given it another method, and its old secret proves nothing then.
    let uses_secrets: bool = row.try_get("uses_secrets")?;
    let right = uses_secrets && stored.as_ref().is_some_and(|digest| secret.matches(digest));
    let revoked = row.try_get("revoked")?;
    let reasons = [
        (!uses_secrets, "other_method"),
        (stored.is_none(), "unknown_secret"),
        (!right, "wrong_secret"),
        (row.try_get("deleted")?, "deleted"),
        (row.try_get("stopped")?, "stopped"),
        (revoked, "revoked_secret"),
        (row.try_get("run_out")?, "expired_secret"),
        (row.try_get("paused")?, "paused_application"),
    ];
    if let Some((_, reason)) = reasons.iter().find(|(refused, _)| *refused) {
        tracing::warn!(machine_id = %machine, reason, "A machine got no token");
        // Somebody still has a secret that was ended: a program that was forgotten, or a thief.
        return Err(if right && revoked {
            TokenError::RevokedSecret
        } else {
            TokenError::InvalidClient
        });
    }
    Ok(Proof {
        machine,
        secret: secret.id(),
        application: row.try_get("application_id")?,
        audience: row.try_get("audience")?,
    })
}

/// RFC 9068 access token of a machine. There is no person and no consent in it.
#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    iat: i64,
    exp: i64,
    jti: Uuid,
    client_id: Uuid,
    scope: &'a str,
    principal_kind: &'a str,
    application_id: Uuid,
}

/// A signed token that nobody may have yet.
pub(crate) struct Signed {
    proof: Proof,
    scopes: Vec<String>,
    response: TokenResponse,
    jti: Uuid,
    issued_at: Timestamp,
    expires_at: Timestamp,
}

/// Signs a token with exactly the permissions asked for, or refuses. It never leaves one out
/// silently, because the program would learn of it only when something fails later.
pub(crate) async fn sign(
    pool: &PgPool,
    oauth: &OAuthState,
    proof: Proof,
    scopes: Vec<OAuthScope>,
) -> Result<Signed, TokenError> {
    let scopes: Vec<String> = scopes
        .iter()
        .map(|scope| scope.as_str().to_owned())
        .collect();
    let (assigned, issued_at): (i64, Timestamp) = sqlx::query_as(
        "SELECT count(*),date_trunc('second',clock_timestamp())
         FROM application_machine_scopes ms JOIN oauth_scopes s ON s.id=ms.scope_id
         WHERE ms.machine_id=$1 AND s.name=ANY($2)",
    )
    .bind(proof.machine)
    .bind(&scopes)
    .fetch_one(pool)
    .await?;
    if usize::try_from(assigned) != Ok(scopes.len()) {
        return Err(TokenError::InvalidScope);
    }
    let lifetime = lifetime(oauth.config.tokens.machine_ttl)?;
    let expires_at = issued_at
        .to_jiff()
        .checked_add(SignedDuration::from_secs(lifetime))
        .map_err(|_| TokenError::Unavailable)?;
    let mut random = [0; 16];
    fill(&mut random).map_err(|_| TokenError::Unavailable)?;
    let jti = uuid::Builder::from_random_bytes(random).into_uuid();
    let scope = scopes.join(" ");
    let key = oauth
        .signing_key()
        .await
        .map_err(|_| TokenError::Unavailable)?;
    let access_token = oauth
        .sign_jwt(
            &key,
            "at+jwt",
            &Claims {
                iss: &oauth.config.issuer,
                sub: &subject(proof.machine),
                aud: &proof.audience,
                iat: issued_at.to_jiff().as_second(),
                exp: expires_at.as_second(),
                jti,
                client_id: proof.machine,
                scope: &scope,
                principal_kind: PRINCIPAL_MACHINE,
                application_id: proof.application,
            },
        )
        .await
        .map_err(|_| TokenError::Unavailable)?;
    // Every reader refuses a longer token.
    if access_token.expose_secret().len() > MAX_ACCESS_JWT_BYTES {
        return Err(TokenError::InvalidScope);
    }
    Ok(Signed {
        proof,
        scopes,
        response: TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: lifetime,
            scope,
            id_token: None,
            refresh_token: None,
        },
        jti,
        issued_at,
        expires_at: expires_at.into(),
    })
}

/// Each token lives up to a fifth shorter than configured, so that machines which started
/// together do not come back together for ever.
fn lifetime(configured: i64) -> Result<i64, TokenError> {
    let mut random = [0; 4];
    fill(&mut random).map_err(|_| TokenError::Unavailable)?;
    let shorter = i64::from(u32::from_le_bytes(random)) % (configured / 5 + 1);
    Ok(configured - shorter)
}

impl Signed {
    /// Stores the receipt if everything still holds, with all of it locked until the commit.
    pub(crate) async fn record<'a>(
        self,
        pool: &'a PgPool,
        oauth: &OAuthState,
    ) -> Result<Pending<'a>, TokenError> {
        #[cfg(test)]
        stop(oauth.machine_stops.before_record.as_ref()).await;
        let proof = &self.proof;
        let mut tx = database::begin(pool).await?;
        locking::deadline(&mut tx, oauth.config.lock_timeout_ms).await?;
        locking::machine(&mut tx, proof.machine).await?;
        for (query, id) in [
            (
                "SELECT id FROM applications WHERE id=$1 FOR SHARE",
                proof.application,
            ),
            (
                "SELECT id FROM application_machines WHERE id=$1 FOR SHARE",
                proof.machine,
            ),
            (
                "SELECT id FROM application_machine_secrets WHERE id=$1 FOR SHARE",
                proof.secret,
            ),
        ] {
            sqlx::query(query).bind(id).execute(&mut *tx).await?;
        }
        let held = sqlx::query(
            "SELECT s.id FROM oauth_scopes s JOIN application_machine_scopes ms ON ms.scope_id=s.id
             WHERE ms.machine_id=$1 AND s.name=ANY($2) ORDER BY s.id FOR SHARE OF s,ms",
        )
        .bind(proof.machine)
        .bind(&self.scopes)
        .fetch_all(&mut *tx)
        .await?;
        if held.len() != self.scopes.len() {
            return Err(TokenError::InvalidScope);
        }
        // Before the INSERT, whose foreign keys lock the same rows and would hide a missing lock.
        #[cfg(test)]
        stop(oauth.machine_stops.while_locked.as_ref()).await;
        // A statement of its own, so it sees what was committed while the locks were awaited.
        let recorded = sqlx::query(
            "INSERT INTO application_machine_tokens
                 (access_jti,token_hash,machine_id,application_id,secret_id,issuer,audience,
                  scope_names,issued_at,expires_at)
             SELECT $1,$2,m.id,a.id,s.id,$3,a.audience,$4,$5,$6
             FROM application_machines m
             JOIN applications a ON a.id=m.application_id
                 AND a.disabled_at IS NULL AND a.deleted_at IS NULL
             JOIN application_machine_secrets s ON s.machine_id=m.id AND s.revoked_at IS NULL
                 AND (s.expires_at IS NULL OR s.expires_at>clock_timestamp())
             WHERE m.id=$7 AND a.id=$8 AND s.id=$9 AND a.audience=$10
                 AND m.disabled_at IS NULL AND m.deleted_at IS NULL AND m.auth_method=$11",
        )
        .bind(self.jti)
        .bind(Sha256::digest(self.response.access_token.expose_secret().as_bytes()).to_vec())
        .bind(&oauth.config.issuer)
        .bind(&self.scopes)
        .bind(self.issued_at)
        .bind(self.expires_at)
        .bind(proof.machine)
        .bind(proof.application)
        .bind(proof.secret)
        .bind(&proof.audience)
        .bind(AuthMethod::ClientSecretBasic.as_str())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if recorded != 1 {
            tracing::warn!(machine_id = %proof.machine, reason = "changed_while_signing", "A machine got no token");
            return Err(TokenError::InvalidClient);
        }
        Ok(Pending {
            tx,
            response: self.response,
            used: Used {
                machine: proof.machine,
                secret: proof.secret,
            },
        })
    }
}

/// A recorded token whose receipt is not committed. Dropping it leaves nothing behind.
pub(crate) struct Pending<'a> {
    tx: Transaction<'a, Postgres>,
    response: TokenResponse,
    used: Used,
}

impl Pending<'_> {
    /// Hands the token out once its receipt is stored for good. The caller keeps its own
    /// deadline out of this, because a commit that was sent can succeed after nobody waits.
    pub(crate) async fn commit(self) -> Result<(TokenResponse, Used), TokenError> {
        self.tx.commit().await?;
        Ok((self.response, self.used))
    }
}

/// A secret that just gave a token.
pub(crate) struct Used {
    machine: Uuid,
    secret: Uuid,
}

impl Used {
    /// Notes the network for operators who look for a secret that leaked. The token is good without
    /// this, so a failure is only logged and nobody waits for it longer than a second.
    pub(crate) async fn note(self, pool: &PgPool, address: Option<&str>) {
        let write = sqlx::query("SELECT record_application_machine_use($1,$2,$3::inet::cidr)")
            .bind(self.machine)
            .bind(self.secret)
            .bind(address.and_then(network))
            .execute(pool);
        let written = tokio::time::timeout(Duration::from_secs(1), write).await;
        if !matches!(written, Ok(Ok(_))) {
            tracing::warn!(machine_id = %self.machine, "The use of a machine secret was not recorded");
        }
    }
}

/// An IPv4 address, or the /64 of an IPv6 one, which belongs to one customer or machine.
fn network(address: &str) -> Option<IpNetwork> {
    let address: IpAddr = address.parse().ok()?;
    let length = match address.to_canonical() {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 64,
    };
    IpNetwork::new(address.to_canonical(), length).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifetime_is_at_most_a_fifth_shorter_and_differs() {
        let drawn: Vec<_> = (0..500).filter_map(|_| lifetime(300).ok()).collect();
        assert_eq!(drawn.len(), 500);
        assert!(drawn.iter().all(|life| (240..=300).contains(life)));
        assert!(drawn.iter().any(|life| *life < 260));
        assert!(drawn.iter().any(|life| *life > 280));
    }

    #[test]
    fn network_groups_ipv6_and_unwraps_mapped_addresses() {
        for (address, expected) in [
            ("198.51.100.7", Some("198.51.100.7/32")),
            ("::ffff:198.51.100.7", Some("198.51.100.7/32")),
            ("2001:db8:1:2:3:4:5:6", Some("2001:db8:1:2:3:4:5:6/64")),
            ("unknown", None),
        ] {
            assert_eq!(
                network(address).map(|found| found.to_string()).as_deref(),
                expected
            );
        }
    }
}
