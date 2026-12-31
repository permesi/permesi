//! Lets people without an account into one application, by the address or company that a sign-in
//! provider confirms. Only the application they are for changes; the provider's own setting may
//! still let nobody in. A block of a person wins over every rule.

use super::{
    ApplicationContext, Error, end_lost_access, finish, finish_and_sign_out, get, hold, transition,
};
use crate::api::{
    handlers::auth::providers::{
        Provider,
        rules::{self, EntryRule, Refused, Wanted},
    },
    mutation::MutationPolicy,
};
use sqlx::PgPool;
use uuid::Uuid;

/// Lists the rules of a live application, newest first.
pub(crate) async fn list(pool: &PgPool, application: Uuid) -> Result<Vec<EntryRule>, Error> {
    get(pool, application).await?;
    Ok(rules::list(pool, Some(application), None).await?)
}

/// Checks the wanted address or company against what the provider answers for. Stores nothing.
pub(crate) async fn read(
    pool: &PgPool,
    provider: Provider,
    text: &str,
) -> Result<Result<Wanted, Refused>, Error> {
    Ok(Wanted::read(pool, provider, text).await?)
}

/// Adds a rule. The caller resolved an operator with a recent sign-in, which is checked again here
/// after the locks.
pub(crate) async fn add(
    pool: &PgPool,
    policy: MutationPolicy,
    context: &ApplicationContext,
    wanted: &Wanted,
) -> Result<Result<EntryRule, Refused>, Error> {
    let mut tx = policy.begin(pool).await?;
    hold(&mut tx, context).await?;
    let application = Some(context.application_id);
    let rule = match rules::add(&mut tx, application, context.user_id, wanted).await? {
        Ok(rule) => rule,
        Err(refused) => return Ok(Err(refused)),
    };
    transition(&mut tx, context, "entry_rule_add", rule.id).await?;
    finish(tx, context).await?;
    Ok(Ok(rule))
}

/// Removes a rule and ends at once what people had only through it.
pub(crate) async fn remove(
    pool: &PgPool,
    policy: MutationPolicy,
    context: &ApplicationContext,
    rule: Uuid,
) -> Result<(), Error> {
    let mut tx = policy.begin(pool).await?;
    hold(&mut tx, context).await?;
    let application = Some(context.application_id);
    if !rules::remove(&mut tx, application, context.user_id, rule).await? {
        return Err(Error::NotFound);
    }
    transition(&mut tx, context, "entry_rule_remove", rule).await?;
    end_lost_access(&mut tx, context.application_id, None).await?;
    finish_and_sign_out(pool, tx, context).await
}
