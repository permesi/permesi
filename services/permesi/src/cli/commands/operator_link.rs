//! `permesi operator-link`: the one-time link for the first operator of an instance.
//!
//! The command needs only a database login that may call `create_operator_link`, and none of
//! the server's settings or OpenBao credentials. It can therefore run beside a live server
//! without using up a one-use credential of that server.

use super::{auth::FrontendUrls, database::ARG_DB_ALLOW_UNVERIFIED_TLS};
use crate::api::handlers::auth::{normalize_email, valid_email};
use clap::{
    Arg, ArgAction, Command,
    builder::{StringValueParser, TypedValueParser},
    value_parser,
};

pub const NAME: &str = "operator-link";
pub const ARG_EMAIL: &str = "email";
pub const ARG_VALID_HOURS: &str = "valid-hours";
pub const ARG_DSN: &str = "operator-link-dsn";
pub const ARG_FRONTEND: &str = "operator-link-frontend";

/// The address as accounts store it.
///
/// # Errors
/// Refuses what no account could have as its address.
pub fn address(value: &str) -> Result<String, &'static str> {
    let email = normalize_email(value);
    if valid_email(&email) {
        Ok(email)
    } else {
        Err("not a valid email address")
    }
}

#[must_use]
pub fn command() -> Command {
    Command::new(NAME)
        .about("Print a one-time link that makes one person the first operator of this instance")
        .long_about("Print a one-time link that makes one person the first operator of this instance. The person signs in with exactly the given address and confirms with a passkey. It works only while the instance never had an operator, and a new link ends the one before. Whoever has the link and can read the mailbox can use it, so when you email the link, keep the time short and ask the person to confirm that they are in.")
        .arg(
            Arg::new(ARG_EMAIL)
                .long(ARG_EMAIL)
                .required(true)
                .value_parser(|value: &str| address(value))
                .help("Address of the person; their account must have confirmed it"),
        )
        .arg(
            Arg::new(ARG_VALID_HOURS)
                .long(ARG_VALID_HOURS)
                .default_value("24")
                .value_parser(value_parser!(i32).range(1..=168))
                .help("Hours until the link ends"),
        )
        .arg(
            Arg::new(ARG_DSN)
                .long("dsn")
                .env("PERMESI_OPERATOR_LINK_DSN")
                .hide_env_values(true)
                .required(true)
                .help("Database connection string with a login that may call create_operator_link"),
        )
        .arg(
            Arg::new(ARG_FRONTEND)
                .long("frontend-base-url")
                .env("PERMESI_FRONTEND_BASE_URL")
                .required(true)
                .value_parser(StringValueParser::new().try_map(FrontendUrls::parse))
                .help("Address of the web app, as the server uses it"),
        )
        .arg(
            Arg::new(ARG_DB_ALLOW_UNVERIFIED_TLS)
                .long(ARG_DB_ALLOW_UNVERIFIED_TLS)
                .env("PERMESI_DB_ALLOW_UNVERIFIED_TLS")
                .action(ArgAction::SetTrue)
                .help("Accept a DSN to a host that is not local without sslmode=verify-full or verify-ca"),
        )
}
