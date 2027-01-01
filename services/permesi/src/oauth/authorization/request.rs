//! Authorization input validation before HTTP authentication or consent behavior.
//!
//! Flow Overview: establish an active registration and exact trusted redirect first,
//! then parse response/scopes/S256/nonce/context. Errors carry a redirect only after
//! that boundary succeeds. Scope IDs and names are snapshotted together so deleting
//! and recreating a registry token cannot revive a pending authorization.
//!
//! Every client needs S256. A public client also needs a nonce with `openid`; a client with a secret
//! may leave it out, because PKCE binds the code to its request and many programs send none. The stored
//! registration says which kind a client is, never the request.

use serde::Deserialize;
use sqlx::{Postgres, Row, Transaction};
use std::collections::HashMap;
use utoipa::IntoParams;
use uuid::Uuid;

use super::{
    Error, ProtocolError,
    crypto::PkceChallenge,
    sign_in::{Prompt, parse_max_age},
    storage::ClientContext,
};
use crate::{
    api::handlers::auth::providers::Provider,
    oauth::{client::ClientType, redirect_uri::RedirectUri, scope::OAuthScope},
};

/// Decoded authorization parameters. Duplicate known parameters fail in Axum's parser;
/// unrecognized extensions are ignored, while unsupported authority inputs fail closed. `claims` is
/// one of the ignored ones, as the metadata announces with `claims_parameter_supported: false`.
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct AuthorizationInput {
    #[param(required = true)]
    pub client_id: Option<String>,
    #[param(required = true)]
    pub redirect_uri: Option<String>,
    #[param(required = true)]
    pub response_type: Option<String>,
    #[param(required = true)]
    pub scope: Option<String>,
    pub state: Option<String>,
    #[param(required = true)]
    pub code_challenge: Option<String>,
    #[param(required = true)]
    pub code_challenge_method: Option<String>,
    /// Returned in the ID token. Public clients have to send it with `openid`. For confidential clients
    /// it is recommended. Refused when empty, longer than 2048 bytes or sent without `openid`.
    pub nonce: Option<String>,
    /// `none`, or a list of `login` (sign in again) and `consent`, separated by a space.
    pub prompt: Option<String>,
    /// Optional sign-in provider from the instance catalog. Ignored for prompt=none.
    pub provider: Option<String>,
    pub response_mode: Option<String>,
    pub request: Option<String>,
    pub request_uri: Option<String>,
    pub resource: Option<String>,
    pub audience: Option<String>,
    /// How many seconds ago the person may have signed in, at most. Digits only; 0 is the same as
    /// `prompt=login`, and more than 30 days count as 30 days. The ID token then has `auth_time`.
    pub max_age: Option<String>,
    pub id_token_hint: Option<String>,
    pub acr_values: Option<String>,
}

/// Trusted and typed request snapshot; no session permissions are accepted by this type.
pub(super) struct ValidatedRequest {
    pub context: ClientContext,
    pub redirect: RedirectUri,
    pub scopes: Vec<RequestedScope>,
    pub state: Option<String>,
    pub challenge: PkceChallenge,
    pub nonce: Option<String>,
    pub prompt: &'static str,
    /// How many seconds before the request the person may have proved who they are, at most.
    pub max_age: Option<i64>,
    pub provider: Option<Provider>,
}

/// Registry-derived authority and description, never a Principal capability.
pub(crate) struct RequestedScope {
    pub id: Uuid,
    pub name: String,
    pub description: String,
}

/// Whether a public client asked for `openid` without a nonce. The client type must come from the
/// locked registration. Checked again on resume and redemption, because the stored row outlives the
/// check at `/authorize`.
pub(super) fn lacks_required_nonce(
    client_type: ClientType,
    openid: bool,
    nonce: Option<&str>,
) -> bool {
    openid && nonce.is_none() && client_type == ClientType::Public
}

impl AuthorizationInput {
    /// Resolves redirect trust before validating the protocol. No normalization or
    /// prefix comparison is permitted, even when the registered URI has a query string.
    pub(super) async fn validate(
        self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<ValidatedRequest, Error> {
        if self
            .state
            .as_ref()
            .is_some_and(|s| s.len() > 2048 || s.chars().any(char::is_control))
        {
            return Err(Error::protocol(ProtocolError::InvalidRequest));
        }
        let public_id = self
            .client_id
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or_else(|| Error::protocol(ProtocolError::InvalidRequest))?;
        let context = super::storage::lock_client(tx, public_id).await?;
        // Parsed first: PostgreSQL has no text with a NUL, so it can't even look for such an address.
        let redirect = self
            .redirect_uri
            .clone()
            .and_then(|uri| RedirectUri::parse(uri, context.client_type).ok())
            .ok_or_else(|| Error::protocol(ProtocolError::InvalidRequest))?;
        let trusted = super::storage::registered_redirect(tx, &context, redirect.as_str()).await?;
        if !trusted {
            return Err(Error::protocol(ProtocolError::InvalidRequest));
        }
        let result = self.validate_protocol(tx, context, redirect.clone()).await;
        result.map_err(|error| error.with_redirect(redirect, self.state.clone()))
    }

    /// Refuses what this server doesn't support. Ignoring such a parameter could let an application
    /// believe that, for example, somebody has just signed in again.
    fn refuse_unsupported(&self) -> Result<(), Error> {
        let refused = |error, description| Err(Error::refused(error, description));
        match self.response_type.as_deref() {
            Some("code") => {}
            Some(_) => {
                return refused(
                    ProtocolError::UnsupportedResponseType,
                    "response_type must be code",
                );
            }
            None => return refused(ProtocolError::InvalidRequest, "response_type is missing"),
        }
        // Discovery advertises only the default `query` mode; naming it explicitly
        // is valid, any other mode is not.
        if self
            .response_mode
            .as_deref()
            .is_some_and(|mode| mode != "query")
        {
            return refused(ProtocolError::InvalidRequest, "response_mode must be query");
        }
        for (parameter, error, description) in [
            (
                &self.request,
                ProtocolError::RequestNotSupported,
                "request is not supported",
            ),
            (
                &self.request_uri,
                ProtocolError::RequestUriNotSupported,
                "request_uri is not supported",
            ),
            (
                &self.resource,
                ProtocolError::InvalidRequest,
                "resource is not supported",
            ),
            (
                &self.audience,
                ProtocolError::InvalidRequest,
                "audience is not supported",
            ),
            (
                &self.id_token_hint,
                ProtocolError::InvalidRequest,
                "id_token_hint is not supported",
            ),
            (
                &self.acr_values,
                ProtocolError::InvalidRequest,
                "acr_values is not supported",
            ),
        ] {
            if parameter.is_some() {
                return refused(error, description);
            }
        }
        Ok(())
    }

    /// Every client has to send an S256 challenge.
    fn challenge(&self) -> Result<PkceChallenge, Error> {
        let method = self.code_challenge_method.as_deref().unwrap_or_default();
        PkceChallenge::parse(self.code_challenge.as_deref().unwrap_or_default(), method).map_err(
            |_| {
                let description = if self.code_challenge.is_none() {
                    "code_challenge is missing, PKCE with S256 is required"
                } else if method != "S256" {
                    "code_challenge_method must be S256"
                } else {
                    "code_challenge is not a valid S256 challenge"
                };
                Error::refused(ProtocolError::InvalidRequest, description)
            },
        )
    }

    /// Checks protocol semantics and client allow-list. Access and
    /// consent are independently required later under row locks, never inferred here.
    async fn validate_protocol(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        context: ClientContext,
        redirect: RedirectUri,
    ) -> Result<ValidatedRequest, Error> {
        self.refuse_unsupported()?;
        let Prompt {
            stored: prompt,
            login,
        } = Prompt::parse(self.prompt.as_deref())?;
        let max_age = parse_max_age(self.max_age.as_deref())?;
        let challenge = self.challenge()?;
        let names = self
            .scope
            .as_deref()
            .ok_or_else(|| Error::refused(ProtocolError::InvalidScope, "scope is missing"))?;
        let scopes = requested_scopes(tx, &context, names).await?;
        let openid = scopes.iter().any(|scope| scope.name == "openid");
        if scopes.iter().any(|scope| scope.name == "offline_access")
            && (!openid || prompt != "consent")
        {
            return Err(Error::refused(
                ProtocolError::InvalidScope,
                "offline_access needs openid and prompt=consent",
            ));
        }
        let nonce_valid = match self.nonce.as_deref() {
            Some(nonce) => {
                openid
                    && !nonce.is_empty()
                    && nonce.len() <= 2048
                    && !nonce.chars().any(char::is_control)
            }
            None => !lacks_required_nonce(context.client_type, openid, None),
        };
        if !nonce_valid {
            return Err(Error::refused(
                ProtocolError::InvalidRequest,
                if self.nonce.is_none() {
                    "nonce is missing, this client needs one with openid"
                } else {
                    "nonce is empty, too long or sent without openid"
                },
            ));
        }
        let provider = if prompt == "none" {
            None
        } else {
            self.provider.as_deref().and_then(Provider::find)
        };
        Ok(ValidatedRequest {
            context,
            redirect,
            scopes,
            state: self.state.clone(),
            challenge,
            nonce: self.nonce.clone(),
            prompt,
            max_age: if login { Some(0) } else { max_age },
            provider,
        })
    }
}

/// Parses exact space-delimited scopes, rejecting duplicates,
/// claim scopes without `openid`, and every token outside the client's registry allow-list.
async fn requested_scopes(
    tx: &mut Transaction<'_, Postgres>,
    context: &ClientContext,
    names: &str,
) -> Result<Vec<RequestedScope>, Error> {
    // One sentence for all, so nobody learns which scopes exist.
    let refused = || {
        Error::refused(
            ProtocolError::InvalidScope,
            "scope has a value that is unknown, repeated or not allowed for this client",
        )
    };
    if names.len() > crate::oauth::scope::MAX_SCOPE_TEXT_BYTES {
        return Err(refused());
    }
    let scopes = OAuthScope::validate_list(names.split(' ').map(str::to_owned).collect())
        .map_err(|_| refused())?;
    if scopes.len() > 64 {
        return Err(refused());
    }
    let openid = scopes.iter().any(|s| s.as_str() == "openid");
    if !openid
        && scopes
            .iter()
            .any(|s| matches!(s.as_str(), "profile" | "email" | "address" | "phone"))
    {
        return Err(Error::refused(
            ProtocolError::InvalidScope,
            "profile, email, address and phone need openid",
        ));
    }
    let names: Vec<String> = scopes.iter().map(|s| s.as_str().to_owned()).collect();
    let rows = sqlx::query("SELECT s.id, s.name, s.description FROM oauth_scopes s JOIN oauth_client_scopes cs ON cs.scope_id=s.id AND cs.application_id=s.application_id WHERE cs.client_id=$1 AND s.application_id=$2 AND s.name=ANY($3) ORDER BY s.id FOR SHARE OF s, cs")
        .bind(context.id).bind(context.application_id).bind(&names).fetch_all(&mut **tx).await?;
    let mut found = rows
        .into_iter()
        .map(|row| {
            let name: String = row.try_get("name")?;
            let scope = RequestedScope {
                id: row.try_get("id")?,
                name: name.clone(),
                description: row.try_get("description")?,
            };
            Ok((name, scope))
        })
        .collect::<Result<HashMap<_, _>, sqlx::Error>>()?;
    // Consent and the code keep the order the client asked for.
    names
        .iter()
        .map(|name| found.remove(name).ok_or_else(refused))
        .collect()
}
