//! Makes the one-time link for the first operator.
//!
//! The code is random, exists only in the printed link, and reaches the database as a hash. The
//! database function decides whether the instance may still get a first operator.

use crate::api::handlers::auth::generate_verification_token;
use anyhow::{Context, Result, bail};
use service_utils::database::{ConnectionTarget, PoolConfig, safe_error_summary};
use sha2::{Digest, Sha256};
use std::{io::Write, time::Duration};

/// Shows nothing: the target holds a database password.
pub struct Args {
    pub database: ConnectionTarget,
    pub email: String,
    pub valid_hours: i32,
    /// Origin of the web app.
    pub frontend: String,
}

impl std::fmt::Debug for Args {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Args").finish_non_exhaustive()
    }
}

/// Stores a new link and prints it once to standard output; it cannot be shown again.
///
/// # Errors
/// Returns an error when the instance already had an operator, when the login may not make
/// links, or when the database cannot be used. Nothing is printed then.
pub async fn execute(args: Args) -> Result<()> {
    let mut link = Vec::new();
    write_link(args, &mut link).await?;
    std::io::stdout()
        .lock()
        .write_all(&link)
        .context("could not print the link; make a new one")
}

/// As [`execute`], into any writer.
pub(crate) async fn write_link(args: Args, out: &mut impl Write) -> Result<()> {
    let Args {
        database,
        email,
        valid_hours,
        frontend,
    } = args;
    let wait = Duration::from_secs(5);
    let pool = PoolConfig::new(1, 0, wait, Duration::from_mins(1), Duration::from_mins(5))?
        .connect(database, "permesi-operator-link")
        .await?;
    let code = generate_verification_token()?;
    let ends =
        sqlx::query_scalar::<_, jiff_sqlx::Timestamp>("SELECT create_operator_link($1,$2,$3)")
            .bind(Sha256::digest(code.as_bytes()).to_vec())
            .bind(&email)
            .bind(valid_hours * 3600)
            .fetch_one(&pool)
            .await;
    service_utils::database::close(&pool).await;
    let ends = match ends {
        Ok(ends) => ends,
        Err(err) => match err
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .as_deref()
        {
            Some("55000") => {
                bail!("this instance already had an operator, so a link cannot name the first one")
            }
            Some("42501") => bail!("this database login may not call create_operator_link"),
            Some("42883") => {
                bail!(
                    "this database has no create_operator_link; stop permesi and apply db/sql/upgrade_permesi.sql"
                )
            }
            _ => bail!("could not store the link: {}", safe_error_summary(&err)),
        },
    };
    writeln!(
        out,
        "{frontend}/operator#token={code}\n\nFor {email}, once, until {}. Whoever can read that mailbox and has this link can use it first: ask the person to confirm that they are in.",
        crate::api::timestamp::rfc3339(ends)
    )?;
    Ok(())
}
