//! What the server says about an authorization whose application demands a new sign-in.
//!
//! The server compares the times and decides; this app only shows its answer. Neither the address of
//! the page nor this tab can say that a demand is met.

use crate::{
    app_lib::{
        AppError,
        api::{get_json_with_credentials, post_json_with_headers_with_credentials_response},
    },
    features::oauth::paths::segment,
};
use serde::Deserialize;
use serde_json::json;

const PENDING: &str = "/v1/auth/authorization";

/// Which parameter of the application decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Demand {
    Login,
    MaxAge,
}

/// What the sign-in page has to show. `proof` lets this browser go back to the application.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Pending {
    /// Nothing special: go on as usual.
    Normal,
    SignIn {
        application: String,
        demand: Demand,
        /// Whether this browser has a session already.
        signed_in: bool,
        /// A provider alone confirmed it.
        provider_only: bool,
        provider: Option<String>,
        proof: String,
    },
    /// The account has nothing of its own to sign in with.
    CreatePasskey {
        application: String,
        provider: Option<String>,
        proof: String,
    },
    /// Only the company's provider decides about the account.
    Company { application: String, proof: String },
}

#[derive(Deserialize)]
struct Declined {
    url: String,
}

/// Reads what the waiting authorization needs.
pub async fn pending(request: &str) -> Result<Pending, AppError> {
    get_json_with_credentials(&format!("{PENDING}?request_id={}", segment(request))).await
}

/// Ends the authorization without a sign-in and returns where the application gets that answer.
pub async fn decline(request: &str, proof: &str) -> Result<String, AppError> {
    let body = json!({"request_id": request, "proof": proof});
    let path = format!("{PENDING}/decline");
    let answer: Declined =
        post_json_with_headers_with_credentials_response(&path, &body, &[]).await?;
    Ok(answer.url)
}
