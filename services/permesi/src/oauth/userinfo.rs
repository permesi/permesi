//! OIDC `UserInfo` disclosure from exact, hash-only access-token issuance receipts.
//!
//! Flow Overview: the HTTP adapter accepts a bounded Bearer token in the Authorization
//! header. SHA-256 of that exact token locates a receipt committed with OpenBao signing;
//! RS256 and every authority claim are then checked against the receipt. Neither an
//! unverified JWT field nor a fabricated database receipt supplies identity or scope.
//! Current user, grant, membership,
//! client and ancestor state must still permit disclosure. Only the issued `openid`,
//! `profile` and `email` scopes select claims; internal principal permissions never do.

use serde::Serialize;
use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, Row as _, postgres::PgRow};
use utoipa::ToSchema;
use uuid::Uuid;

use super::oidc::{AccessClaims, AccessVerifyError, OAuthState};

/// Minimal public subject and optional registry-authorized profile claims.
#[derive(Serialize, ToSchema)]
pub(crate) struct UserInfo {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
}

/// Distinguishes a denied token from a storage failure without reflecting token contents.
pub(crate) enum UserInfoError {
    InvalidToken,
    Limited,
    Unavailable,
}

/// Resolves only a live, originally issued OIDC access token under current authority.
///
/// Publishing public profile attributes never expands an application's OAuth scopes:
/// `preferred_username`, `profile`, `picture`, and `website` are included only when
/// BOTH the issued access token carries the `profile` scope AND the user explicitly
/// published the corresponding attribute.
pub(crate) async fn resolve(
    pool: &PgPool,
    oauth: &OAuthState,
    public_identity: &crate::public_identity::PublicIdentityConfig,
    token: &str,
) -> Result<UserInfo, UserInfoError> {
    let issuer = oauth
        .config
        .issuer
        .as_deref()
        .ok_or(UserInfoError::Unavailable)?;
    let audience = oauth
        .config
        .audience
        .as_deref()
        .ok_or(UserInfoError::Unavailable)?;
    let hash = Sha256::digest(token.as_bytes()).to_vec();
    let row = load_receipt(pool, issuer, audience, &hash).await?;
    let db_now: jiff_sqlx::Timestamp = row
        .try_get("db_now")
        .map_err(|_| UserInfoError::Unavailable)?;
    let claims = oauth
        .verify_access_token(token, db_now.to_jiff().as_second())
        .await
        .map_err(|error| match error {
            AccessVerifyError::Invalid => UserInfoError::InvalidToken,
            AccessVerifyError::Unavailable => UserInfoError::Unavailable,
        })?;
    let scopes = check_receipt(&row, &claims)?;
    let email: String = row
        .try_get("email")
        .map_err(|_| UserInfoError::Unavailable)?;
    let name: Option<String> = row
        .try_get("display_name")
        .map_err(|_| UserInfoError::Unavailable)?;
    let verified: bool = row
        .try_get("email_verified")
        .map_err(|_| UserInfoError::Unavailable)?;
    let public_id: Option<Uuid> = row
        .try_get("public_id")
        .map_err(|_| UserInfoError::Unavailable)?;
    let username: Option<String> = row
        .try_get("public_username")
        .map_err(|_| UserInfoError::Unavailable)?;
    let profile_public: bool = row
        .try_get("profile_public")
        .map_err(|_| UserInfoError::Unavailable)?;
    let avatar_public: bool = row
        .try_get("avatar_public")
        .map_err(|_| UserInfoError::Unavailable)?;
    let has_avatar: bool = row
        .try_get("has_avatar")
        .map_err(|_| UserInfoError::Unavailable)?;
    let show_website: bool = row
        .try_get("show_website")
        .map_err(|_| UserInfoError::Unavailable)?;
    let website_url: Option<String> = row
        .try_get("website_url")
        .map_err(|_| UserInfoError::Unavailable)?;

    let profile_scope = scopes.iter().any(|scope| scope == "profile");
    let email_allowed = scopes.iter().any(|scope| scope == "email");
    let public_claims = select_public_claims(
        profile_scope,
        &PublicClaimSource {
            public_id,
            username,
            profile_public,
            avatar_public,
            has_avatar,
            website_visibility: if show_website {
                crate::api::handlers::public_profile::FieldVisibility::Public
            } else {
                crate::api::handlers::public_profile::FieldVisibility::Private
            },
            website_url,
        },
        public_identity,
    );
    Ok(UserInfo {
        sub: claims.sub.to_string(),
        name: if profile_scope { name } else { None },
        preferred_username: public_claims.preferred_username,
        profile: public_claims.profile,
        picture: public_claims.picture,
        website: public_claims.website,
        email: email_allowed.then_some(email),
        email_verified: email_allowed.then_some(verified),
    })
}

struct PublicClaimSource {
    public_id: Option<Uuid>,
    username: Option<String>,
    profile_public: bool,
    avatar_public: bool,
    has_avatar: bool,
    website_visibility: crate::api::handlers::public_profile::FieldVisibility,
    website_url: Option<String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct SelectedPublicClaims {
    preferred_username: Option<String>,
    profile: Option<String>,
    picture: Option<String>,
    website: Option<String>,
}

/// Selects OIDC profile claims derived from optional public identity attributes.
/// Publishing public attributes never expands an application's OAuth scopes: every
/// claim requires BOTH `profile` scope AND explicit user publication.
fn select_public_claims(
    profile_scope: bool,
    source: &PublicClaimSource,
    public_identity: &crate::public_identity::PublicIdentityConfig,
) -> SelectedPublicClaims {
    if !profile_scope {
        return SelectedPublicClaims::default();
    }
    let preferred_username = if source.profile_public {
        source.username.clone()
    } else {
        None
    };
    let profile = if source.profile_public {
        source
            .username
            .as_deref()
            .map(|handle| public_identity.profile_url(handle))
    } else {
        None
    };
    let picture = if source.avatar_public && source.has_avatar {
        source
            .public_id
            .map(|id| public_identity.stable_avatar_url(id, 256))
    } else {
        None
    };
    let website = if source.profile_public
        && matches!(
            source.website_visibility,
            crate::api::handlers::public_profile::FieldVisibility::Public
        ) {
        source.website_url.clone()
    } else {
        None
    };
    SelectedPublicClaims {
        preferred_username,
        profile,
        picture,
        website,
    }
}

/// Loads only a currently authorized receipt and user profile by exact token hash.
async fn load_receipt(
    pool: &PgPool,
    issuer: &str,
    audience: &str,
    hash: &[u8],
) -> Result<PgRow, UserInfoError> {
    sqlx::query(
        "SELECT clock_timestamp() AS db_now,i.user_id,u.email::text AS email,u.display_name,
                u.email_verified_at IS NOT NULL AS email_verified,i.scope_names,
                i.access_jti,c.client_id AS public_client_id,i.application_id,
                i.organization_id,i.grant_id,i.issued_at,i.access_expires_at,
                pp.public_id,pp.username AS public_username,
                COALESCE(pp.profile_public, FALSE) AS profile_public,
                COALESCE(pp.avatar_public, FALSE) AS avatar_public,
                COALESCE(pp.show_website, FALSE) AS show_website,
                pp.website_url,
                (ua.user_id IS NOT NULL) AS has_avatar
         FROM oauth_token_issuances i
         JOIN users u ON u.id=i.user_id AND u.status='active'
            AND u.authorization_revision=i.authorization_revision
         LEFT JOIN user_public_profiles pp ON pp.user_id=u.id
         LEFT JOIN user_avatars ua ON ua.user_id=u.id
         JOIN oauth_grants g ON g.id=i.grant_id AND g.user_id=i.user_id AND g.revoked_at IS NULL
         JOIN org_memberships m ON m.user_id=i.user_id AND m.org_id=i.organization_id AND m.status='active'
         JOIN oauth_clients c ON c.id=i.client_id AND c.application_id=i.application_id
            AND c.deleted_at IS NULL AND c.disabled_at IS NULL
         JOIN applications a ON a.id=i.application_id AND a.deleted_at IS NULL
         JOIN environments e ON e.id=a.environment_id AND e.deleted_at IS NULL
         JOIN projects p ON p.id=e.project_id AND p.deleted_at IS NULL
         JOIN organizations o ON o.id=p.org_id AND o.id=i.organization_id AND o.deleted_at IS NULL
         WHERE i.access_token_hash=$1 AND i.issuer=$2 AND i.audience=$3
           AND i.issued_at<=clock_timestamp() AND i.access_expires_at>clock_timestamp()
           AND 'openid'=ANY(i.scope_names)
         LIMIT 1",
    )
    .bind(hash)
    .bind(issuer)
    .bind(audience)
    .fetch_optional(pool)
    .await
    .map_err(|_| UserInfoError::Unavailable)?
    .ok_or(UserInfoError::InvalidToken)
}

/// Authorizes only exact signed claims from this receipt, including scopes and tenant.
/// Internal principal roles/scopes never participate in this delegated decision.
fn check_receipt(row: &PgRow, claims: &AccessClaims) -> Result<Vec<String>, UserInfoError> {
    let subject: Uuid = row
        .try_get("user_id")
        .map_err(|_| UserInfoError::Unavailable)?;
    let scopes: Vec<String> = row
        .try_get("scope_names")
        .map_err(|_| UserInfoError::Unavailable)?;
    let jti: Uuid = row
        .try_get("access_jti")
        .map_err(|_| UserInfoError::Unavailable)?;
    let client: Uuid = row
        .try_get("public_client_id")
        .map_err(|_| UserInfoError::Unavailable)?;
    let application: Uuid = row
        .try_get("application_id")
        .map_err(|_| UserInfoError::Unavailable)?;
    let organization: Uuid = row
        .try_get("organization_id")
        .map_err(|_| UserInfoError::Unavailable)?;
    let grant: Uuid = row
        .try_get("grant_id")
        .map_err(|_| UserInfoError::Unavailable)?;
    let issued_at: jiff_sqlx::Timestamp = row
        .try_get("issued_at")
        .map_err(|_| UserInfoError::Unavailable)?;
    let expires_at: jiff_sqlx::Timestamp = row
        .try_get("access_expires_at")
        .map_err(|_| UserInfoError::Unavailable)?;
    if claims.sub != subject
        || claims.jti != jti
        || claims.client_id != client
        || claims.application_id != application
        || claims.organization_id != organization
        || claims.grant_id != grant
        || claims.iat != issued_at.to_jiff().as_second()
        || claims.exp != expires_at.to_jiff().as_second()
        || claims.scope != scopes.join(" ")
    {
        return Err(UserInfoError::InvalidToken);
    }
    Ok(scopes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::public_identity::PublicIdentityConfig;

    #[test]
    fn public_userinfo_claims_require_both_profile_scope_and_explicit_publication()
    -> anyhow::Result<()> {
        let cfg = PublicIdentityConfig::disabled(
            "https://auth.permesi.com",
            "https://permesi.com",
            2 * 1024 * 1024,
            90,
        )?;
        let public_id = Uuid::new_v4();
        let all_public = PublicClaimSource {
            public_id: Some(public_id),
            username: Some("alice".to_owned()),
            profile_public: true,
            avatar_public: true,
            has_avatar: true,
            website_visibility: crate::api::handlers::public_profile::FieldVisibility::Public,
            website_url: Some("https://alice.example".to_owned()),
        };

        // Without `profile` scope, public attributes are never added to OIDC UserInfo.
        assert_eq!(
            select_public_claims(false, &all_public, &cfg),
            SelectedPublicClaims::default()
        );

        // With `profile` scope and everything published, all four claims resolve.
        assert_eq!(
            select_public_claims(true, &all_public, &cfg),
            SelectedPublicClaims {
                preferred_username: Some("alice".to_owned()),
                profile: Some("https://permesi.com/alice".to_owned()),
                picture: Some(format!("https://auth.permesi.com/a/{public_id}?s=256")),
                website: Some("https://alice.example".to_owned()),
            }
        );

        // Avatar published independently of public profile releases only `picture`.
        let avatar_only = PublicClaimSource {
            profile_public: false,
            ..all_public
        };
        assert_eq!(
            select_public_claims(true, &avatar_only, &cfg),
            SelectedPublicClaims {
                preferred_username: None,
                profile: None,
                picture: Some(format!("https://auth.permesi.com/a/{public_id}?s=256")),
                website: None,
            }
        );

        // Public profile with website private and `avatar_public = false` withholds both.
        let profile_no_website_or_avatar = PublicClaimSource {
            profile_public: true,
            avatar_public: false,
            website_visibility: crate::api::handlers::public_profile::FieldVisibility::Private,
            ..avatar_only
        };
        assert_eq!(
            select_public_claims(true, &profile_no_website_or_avatar, &cfg),
            SelectedPublicClaims {
                preferred_username: Some("alice".to_owned()),
                profile: Some("https://permesi.com/alice".to_owned()),
                picture: None,
                website: None,
            }
        );
        Ok(())
    }
}
