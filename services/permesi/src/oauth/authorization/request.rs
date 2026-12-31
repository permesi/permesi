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

use super::{Error, ProtocolError, crypto::PkceChallenge, storage::ClientContext};
use crate::{
    api::handlers::auth::providers::Provider,
    oauth::{client::ClientType, redirect_uri::RedirectUri, scope::OAuthScope},
};

/// Decoded authorization parameters. Duplicate known parameters fail in Axum's parser;
/// unrecognized extensions are ignored, while unsupported authority inputs fail closed.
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
    pub prompt: Option<String>,
    /// Optional sign-in provider from the instance catalog. Ignored for prompt=none.
    pub provider: Option<String>,
    pub response_mode: Option<String>,
    pub request: Option<String>,
    pub request_uri: Option<String>,
    pub claims: Option<String>,
    pub resource: Option<String>,
    pub audience: Option<String>,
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
    pub prompt: String,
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
        let redirect = self
            .redirect_uri
            .as_deref()
            .filter(|uri| uri.len() <= 2048)
            .ok_or_else(|| Error::protocol(ProtocolError::InvalidRequest))?;
        let trusted = super::storage::registered_redirect(tx, &context, redirect).await?;
        if !trusted {
            return Err(Error::protocol(ProtocolError::InvalidRequest));
        }
        let redirect = RedirectUri::parse(redirect.to_owned(), context.client_type)
            .map_err(|_| Error::protocol(ProtocolError::InvalidRequest))?;
        let result = self.validate_protocol(tx, context, redirect.clone()).await;
        result.map_err(|error| error.with_redirect(redirect, self.state.clone()))
    }

    /// Checks protocol semantics and client allow-list. Access and
    /// consent are independently required later under row locks, never inferred here.
    async fn validate_protocol(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        context: ClientContext,
        redirect: RedirectUri,
    ) -> Result<ValidatedRequest, Error> {
        if self.response_type.as_deref() != Some("code") {
            return Err(Error::protocol(if self.response_type.is_some() {
                ProtocolError::UnsupportedResponseType
            } else {
                ProtocolError::InvalidRequest
            }));
        }
        // Discovery advertises only the default `query` mode; naming it explicitly
        // is valid, any other mode is not.
        if self
            .response_mode
            .as_deref()
            .is_some_and(|mode| mode != "query")
        {
            return Err(Error::protocol(ProtocolError::InvalidRequest));
        }
        if self.request.is_some() {
            return Err(Error::protocol(ProtocolError::RequestNotSupported));
        }
        if self.request_uri.is_some() {
            return Err(Error::protocol(ProtocolError::RequestUriNotSupported));
        }
        if [
            self.claims.as_ref(),
            self.resource.as_ref(),
            self.audience.as_ref(),
            self.max_age.as_ref(),
            self.id_token_hint.as_ref(),
            self.acr_values.as_ref(),
        ]
        .iter()
        .any(Option::is_some)
        {
            return Err(Error::protocol(ProtocolError::InvalidRequest));
        }
        let prompt = match self.prompt.as_deref() {
            None => "default",
            Some("none") => "none",
            Some("consent") => "consent",
            _ => return Err(Error::protocol(ProtocolError::InvalidRequest)),
        }
        .to_owned();
        let challenge = PkceChallenge::parse(
            self.code_challenge.as_deref().unwrap_or_default(),
            self.code_challenge_method.as_deref().unwrap_or_default(),
        )
        .map_err(|_| Error::protocol(ProtocolError::InvalidRequest))?;
        let names = self
            .scope
            .as_deref()
            .ok_or_else(|| Error::protocol(ProtocolError::InvalidScope))?;
        let scopes = requested_scopes(tx, &context, names).await?;
        let openid = scopes.iter().any(|scope| scope.name == "openid");
        if scopes.iter().any(|scope| scope.name == "offline_access")
            && (!openid || prompt != "consent")
        {
            return Err(Error::protocol(ProtocolError::InvalidScope));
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
            return Err(Error::protocol(ProtocolError::InvalidRequest));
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
    if names.len() > crate::oauth::scope::MAX_SCOPE_TEXT_BYTES {
        return Err(Error::protocol(ProtocolError::InvalidScope));
    }
    let scopes = OAuthScope::validate_list(names.split(' ').map(str::to_owned).collect())
        .map_err(|_| Error::protocol(ProtocolError::InvalidScope))?;
    if scopes.len() > 64 {
        return Err(Error::protocol(ProtocolError::InvalidScope));
    }
    let openid = scopes.iter().any(|s| s.as_str() == "openid");
    if !openid
        && scopes
            .iter()
            .any(|s| matches!(s.as_str(), "profile" | "email" | "address" | "phone"))
    {
        return Err(Error::protocol(ProtocolError::InvalidScope));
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
        .map(|name| {
            found
                .remove(name)
                .ok_or_else(|| Error::protocol(ProtocolError::InvalidScope))
        })
        .collect()
}
