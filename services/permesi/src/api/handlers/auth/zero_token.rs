//! Admission (zero) tokens of Genesis: whether one is valid, and using one only once.
//!
//! Flow Overview:
//! - Every step that asks for a token checks it offline with [`require_zero_token`]. The same token
//!   may come again until it expires; sign-ins have a single-use exchange of their own.
//! - A token fits only the steps it was requested for. Each caller says which purpose it accepts,
//!   and a token with any other one, or with none, is an invalid token.
//! - The steps that send mail use [`require_unused`] instead. It also asks the database, before
//!   anything is charged to a mailbox, so a repeated token uses up nobody's allowance.
//! - [`Admission::spend`] then stores the token's ID as the first statement of the transaction that
//!   queues the mail. Only that decides: of two requests with the same token one gets the ID, on
//!   whichever replica, and a transaction that fails gives it back.
//!
//! A solved puzzle of the human check has a random ID too and is spent in the same table, but in a
//! statement of its own: a request that is refused later does not give it back.
//!
//! Only the ID and the expiry are stored, never the token or an address. The database's own clock
//! decides whether a token can still be spent and when its ID is deleted, so an ID that was deleted
//! can never be used again.

use anyhow::Result;
use axum::http::{HeaderMap, StatusCode};
use sqlx::{PgConnection, PgExecutor, PgPool};
use uuid::Uuid;

use admission_token::AdmissionPurpose;

use crate::api::handlers::{AdmissionVerifier, verify_token, verify_token_claims};

const ZERO_TOKEN_HEADER: &str = "x-permesi-zero-token";

#[derive(Debug)]
pub(super) enum ZeroTokenError {
    Missing,
    Invalid,
    /// The database could not say whether the token was used.
    Unavailable,
}

/// A valid admission that nobody used yet when it was checked. Spend it to be sure.
#[derive(Debug)]
pub(super) struct Admission {
    id: Uuid,
    expires_at: i64,
}

impl Admission {
    /// Uses the admission up and says whether it was still unused and valid. Call it first in the
    /// transaction it pays for, and change nothing when it answers `false`.
    pub(super) async fn spend(self, connection: &mut PgConnection) -> Result<bool, sqlx::Error> {
        spend(connection, self.id, self.expires_at).await
    }

    /// One that no other request has.
    #[cfg(test)]
    pub(super) fn fresh() -> Self {
        Self {
            id: Uuid::new_v4(),
            expires_at: jiff::Timestamp::now().as_second() + 120,
        }
    }

    #[cfg(test)]
    pub(super) fn expired() -> Self {
        Self {
            expires_at: jiff::Timestamp::now().as_second() - 1,
            ..Self::fresh()
        }
    }
}

/// Uses up a random ID that is good until `expires_at`, and says whether it still was unused and
/// valid. A solved puzzle of the human check is spent here too.
pub(super) async fn spend(
    db: impl PgExecutor<'_>,
    id: Uuid,
    expires_at: i64,
) -> Result<bool, sqlx::Error> {
    let spent = sqlx::query(
        "INSERT INTO spent_admissions (id, expires_at)
         SELECT $1, to_timestamp($2) WHERE to_timestamp($2) > clock_timestamp()
         ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(expires_at)
    .execute(db)
    .await?;
    Ok(spent.rows_affected() == 1)
}

/// Deletes the IDs of tokens that expired and returns how many. Several replicas may run it together.
/// The rows are not locked first: that takes the right to change them, which the service lacks.
pub(super) async fn forget_expired(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let deleted = sqlx::query("DELETE FROM spent_admissions WHERE expires_at <= clock_timestamp()")
        .execute(pool)
        .await?;
    Ok(deleted.rows_affected())
}

/// Requires a valid token that was not used for a mail yet, and fails closed when the database
/// cannot say. It decides nothing for good: see [`Admission::spend`].
pub(super) async fn require_unused(
    headers: &HeaderMap,
    admission: &AdmissionVerifier,
    pool: &PgPool,
    timeout_ms: i64,
    purpose: AdmissionPurpose,
) -> Result<Admission, ZeroTokenError> {
    let token = extract_zero_token(headers).ok_or(ZeroTokenError::Missing)?;
    let claims = verify_token_claims(admission, &token, purpose)
        .await
        .ok_or(ZeroTokenError::Invalid)?;
    let (Ok(id), Ok(expires_at)) = (
        Uuid::parse_str(&claims.jti),
        admission_token::unix_from_rfc3339(&claims.exp),
    ) else {
        return Err(ZeroTokenError::Invalid);
    };
    let used: bool = super::registration::bounded(timeout_ms, async {
        Ok(
            sqlx::query_scalar("SELECT EXISTS(SELECT FROM spent_admissions WHERE id=$1)")
                .bind(id)
                .fetch_one(pool)
                .await?,
        )
    })
    .await
    .map_err(|_| {
        tracing::error!("Could not check whether an admission token was used");
        ZeroTokenError::Unavailable
    })?;
    if used {
        return Err(ZeroTokenError::Invalid);
    }
    Ok(Admission { id, expires_at })
}

/// Outcome of a diagnostic check with the sign-in verifier. Keeps token details private.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LoginAdmission {
    Accepted,
    Rejected,
    Unavailable,
}

/// Inspect the admission header after the caller has authorized an operator. This offline
/// check never spends the token, records an admission or logs a verification result.
pub(crate) async fn inspect_login(
    headers: &HeaderMap,
    admission: &AdmissionVerifier,
) -> LoginAdmission {
    let Some(token) = extract_zero_token(headers) else {
        return LoginAdmission::Rejected;
    };
    match admission
        .inspect_token(&token, AdmissionPurpose::Login)
        .await
    {
        Some(Some(_)) => LoginAdmission::Accepted,
        Some(None) => LoginAdmission::Rejected,
        None => LoginAdmission::Unavailable,
    }
}

/// Requires a valid token that was requested for this purpose.
pub(super) async fn require_zero_token(
    headers: &HeaderMap,
    admission: &AdmissionVerifier,
    purpose: AdmissionPurpose,
) -> Result<(), ZeroTokenError> {
    let Some(zero_token) = extract_zero_token(headers) else {
        return Err(ZeroTokenError::Missing);
    };

    if verify_token(admission, &zero_token, purpose).await {
        Ok(())
    } else {
        Err(ZeroTokenError::Invalid)
    }
}

pub(super) fn zero_token_error_response(err: &ZeroTokenError) -> (StatusCode, String) {
    match err {
        ZeroTokenError::Missing => (StatusCode::BAD_REQUEST, "Missing zero token".to_string()),
        ZeroTokenError::Invalid => (StatusCode::BAD_REQUEST, "Invalid token".to_string()),
        ZeroTokenError::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Try again later".to_string(),
        ),
    }
}

fn extract_zero_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(ZERO_TOKEN_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        // An admission token is a few hundred bytes; longer text is refused before parsing.
        .filter(|token| !token.is_empty() && token.len() <= 4096)
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::{
        ZERO_TOKEN_HEADER, ZeroTokenError, extract_zero_token, require_zero_token,
        zero_token_error_response,
    };
    use crate::api::handlers::AdmissionVerifier;
    use admission_token::{AdmissionPurpose, PaserkKey, PaserkKeySet};
    use anyhow::Result;
    use axum::http::{HeaderMap, HeaderValue, StatusCode};

    fn admission_verifier() -> Result<AdmissionVerifier> {
        let key = PaserkKey::from_ed25519_public_key_bytes(&[7u8; 32])?;
        let keyset = PaserkKeySet {
            version: "v4".to_string(),
            purpose: "public".to_string(),
            active_kid: key.kid.clone(),
            keys: vec![key],
        };
        Ok(AdmissionVerifier::new(
            keyset,
            "https://genesis.test".to_string(),
            "permesi".to_string(),
        ))
    }

    #[test]
    fn extract_zero_token_trims_value() {
        let mut headers = HeaderMap::new();
        headers.insert(ZERO_TOKEN_HEADER, HeaderValue::from_static("  token  "));
        assert_eq!(extract_zero_token(&headers), Some("token".to_string()));
    }

    #[test]
    fn zero_token_error_response_maps_status() {
        let (status, message) = zero_token_error_response(&ZeroTokenError::Missing);
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(message, "Missing zero token");
    }

    #[tokio::test]
    async fn require_zero_token_missing_header() -> Result<()> {
        let headers = HeaderMap::new();
        let admission = admission_verifier()?;
        let err = require_zero_token(&headers, &admission, AdmissionPurpose::Login)
            .await
            .err();
        assert!(matches!(err, Some(ZeroTokenError::Missing)));
        Ok(())
    }
}
