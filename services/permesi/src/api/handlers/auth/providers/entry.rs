//! People who come in through a provider without registering here first.
//!
//! Flow Overview:
//! 1) The provider confirms a permanent identifier and, when asked, proof of an address.
//!    Only a host can bind an address to a rule. Verified addresses always use the stranger path.
//! 2) An unknown identifier gets an account in the transaction of its first sign-in, if the settings
//!    of the provider or a rule of an application let it in. Somebody whom no rule names, because the
//!    provider is open to anyone, also needs what the signup form needs: a signup mode that accepts
//!    the address, and the human check where one is on. Nothing remains of a refused one.
//! 3) Every later sign-in stores what the provider confirms now and asks the same rules again.
//!
//! Security boundary: the permanent identifier says who somebody is, and the address only whether
//! they may enter. An address therefore never leads to an account that exists already, and a rule for
//! an address is tied to the first identifier that uses it. An account that a domain let in belongs
//! to that company: only the provider signs it in, so that somebody who left cannot come back with a
//! passkey. The rules themselves are functions of the database, which applications ask too.

use super::{
    Failure, Provider,
    catalog::{AnswersFor, Description},
    settings, unavailable,
};
use crate::api::handlers::auth::{
    authority_guard::FACTOR_RECENT_AUTH_SECONDS,
    registration::{Policy, parse_domain},
    storage::Replaced,
    types::AccountKind,
    utils::{normalize_email, valid_email},
};
use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

/// Who signed in, as the provider says.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Person {
    /// The permanent identifier.
    pub(super) subject: String,
    /// A missing address matters only for people relying on this provider for entry.
    pub(super) address: Result<Address, Failure>,
}

impl Person {
    /// Keep identity independent of address proof so a connection works without email.
    pub(super) fn new(subject: String, answers: &AnswersFor<'_>, address: Option<Address>) -> Self {
        let address = match answers {
            AnswersFor::Nobody => Err(Failure::NoNewPeople),
            _ => address.ok_or(Failure::Unverified),
        };
        Self { subject, address }
    }
}

/// What `users.email` holds.
const MAX_EMAIL_BYTES: usize = 255;

/// An address supported by the proof required for this provider.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Address {
    email: String,
    /// The company that manages the account at the provider, by its domain.
    organization: Option<String>,
}

impl Address {
    pub(super) fn email(&self) -> &str {
        &self.email
    }

    /// Require literal Boolean proof and a usable mailbox. A verifier may only have checked
    /// delivery once, so only a host may assert an organization or a domain it owns.
    pub(super) fn confirmed(
        answers: &AnswersFor<'_>,
        email: Option<&Value>,
        verified: Option<&Value>,
        hosted: Option<&Value>,
    ) -> Option<Self> {
        if verified != Some(&Value::Bool(true)) {
            return None;
        }
        let email = normalize_email(email?.as_str()?);
        if email.len() > MAX_EMAIL_BYTES || !valid_email(&email) {
            return None;
        }
        let mailbox = email.parse::<lettre::Address>().ok()?;
        let domain = parse_domain(mailbox.domain()).ok()?;
        let organization = match answers {
            AnswersFor::Nobody => return None,
            AnswersFor::Verified(_) => None,
            AnswersFor::Hosted { own } => match hosted {
                Some(hosted) => Some(parse_domain(hosted.as_str()?).ok()?),
                None if own.contains(&domain.as_str()) => None,
                None => return None,
            },
            // The server stands for the company behind each of its domains. A subdomain is another.
            AnswersFor::Domains { domains, .. } => {
                if !domains.contains(&domain) {
                    return None;
                }
                Some(domain)
            }
        };
        Some(Self {
            email,
            organization,
        })
    }
}

/// The result of trying to create an account.
pub(super) enum Created {
    Account(Uuid),
    /// The address or the identifier has an account already, maybe since a moment ago.
    Exists,
    /// This server takes no addresses of that domain.
    RefusedDomain,
}

/// Creates the account, its connection and its origin, without any session. The caller must check
/// [`admitted`] on the same transaction before committing.
///
/// A signup with this address that nobody confirmed goes away first. Otherwise somebody could
/// register the address of another person in advance and share the account after their first click.
///
/// `ends` is the session that this sign-in ends, if it will be complete.
pub(super) async fn create(
    connection: &mut PgConnection,
    policy: &Policy,
    provider: Provider,
    subject: &str,
    address: &Address,
    revision: Uuid,
    ends: Option<&mut Replaced>,
) -> Result<Created, Failure> {
    let storage = |error: sqlx::Error| unavailable("create an account", &error);
    if !policy.accepts_from_provider(&address.email) {
        return Ok(Created::RefusedDomain);
    }
    if let Some((unconfirmed, true)) = holder(connection, &address.email).await? {
        lock_accounts(connection, &[unconfirmed]).await?;
    }
    if !free(connection, &address.email).await? {
        return Ok(Created::Exists);
    }
    let created: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO users (email,status,email_verified_at) VALUES ($1,'active',NOW())
         ON CONFLICT (email) DO NOTHING RETURNING id",
    )
    .bind(&address.email)
    .fetch_optional(&mut *connection)
    .await
    .map_err(storage)?;
    let Some(user) = created else {
        return Ok(Created::Exists);
    };
    // Before the connection, which refers to the provider and locks its settings.
    if let Some(ends) = ends {
        ends.lock(connection)
            .await
            .map_err(|error| unavailable("lock the old session", &error))?;
    }
    let connected = sqlx::query(
        "INSERT INTO user_identities (user_id,provider,subject,last_used_at) VALUES ($1,$2,$3,NOW())
         ON CONFLICT DO NOTHING",
    )
    .bind(user)
    .bind(provider.id())
    .bind(subject)
    .execute(&mut *connection)
    .await
    .map_err(storage)?
    .rows_affected()
        == 1;
    if !connected {
        return Err(super::refused(
            provider,
            "another sign-in just connected this account",
        ));
    }
    settings::hold(connection, provider, revision).await?;
    let recorded = sqlx::query(
        "INSERT INTO user_origins (user_id,provider,subject,address,organization,company,confirmed_at)
         SELECT $1,$2,$3,$4,$5,EXISTS (
             SELECT FROM entry_rules r JOIN identity_providers p ON p.provider=r.provider
             LEFT JOIN applications a ON a.id=r.application_id
             WHERE r.provider=$2 AND r.kind='domain' AND r.value=$5
                 AND CASE WHEN r.application_id IS NULL THEN p.new_people='listed'
                     ELSE a.disabled_at IS NULL AND a.deleted_at IS NULL END),NOW()
         ON CONFLICT (provider,subject) DO NOTHING",
    )
    .bind(user)
    .bind(provider.id())
    .bind(subject)
    .bind(&address.email)
    .bind(&address.organization)
    .execute(&mut *connection)
    .await
    .map_err(storage)?
    .rows_affected()
        == 1;
    // Somebody came in with it, disconnected it and still has that account.
    if !recorded {
        return Err(super::refused(
            provider,
            "somebody came in with this account before and disconnected it",
        ));
    }
    Ok(Created::Account(user))
}

/// The account that has this address, and whether it is only a signup that nobody confirmed, which
/// gives way. An operator never does. It locks nothing: an account that stays is no business of this
/// sign-in, and its owner may be changing it.
async fn holder(
    connection: &mut PgConnection,
    email: &str,
) -> Result<Option<(Uuid, bool)>, Failure> {
    sqlx::query_as(
        "SELECT id,status='pending_verification' AND NOT EXISTS
             (SELECT FROM platform_operators WHERE user_id=users.id)
         FROM users WHERE email=$1",
    )
    .bind(email)
    .fetch_optional(connection)
    .await
    .map_err(|error| unavailable("look for an account", &error))
}

/// Locks accounts that this sign-in may change the address of or delete, in the order of
/// [`super::super::authority_guard`].
async fn lock_accounts(connection: &mut PgConnection, accounts: &[Uuid]) -> Result<(), Failure> {
    sqlx::query("SELECT FROM users WHERE id=ANY($1) ORDER BY id FOR UPDATE")
        .bind(accounts)
        .execute(connection)
        .await
        .map(|_| ())
        .map_err(|error| unavailable("lock an account", &error))
}

/// Whether no account has this address. An unconfirmed signup is deleted. The caller locked it before
/// any session or setting; one that appeared since is taken only if nobody else holds it.
///
/// Only the account that was looked at and then locked is deleted, and only while it still has this
/// address, waits for its confirmation and is no operator. If anything of that changed meanwhile, the
/// address may belong to somebody who just confirmed it, so the person has to try again.
async fn free(connection: &mut PgConnection, email: &str) -> Result<bool, Failure> {
    let storage = |error: sqlx::Error| unavailable("delete an unconfirmed account", &error);
    let Some((user, unconfirmed)) = holder(connection, email).await? else {
        return Ok(true);
    };
    if !unconfirmed {
        return Ok(false);
    }
    let locked: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM users WHERE id=$1 FOR UPDATE NOWAIT")
            .bind(user)
            .fetch_optional(&mut *connection)
            .await
            .map_err(storage)?;
    if locked.is_none() {
        return Err(unavailable("lock an unconfirmed account", &"it is gone"));
    }
    let deleted = sqlx::query(
        "DELETE FROM users WHERE id=$1 AND email=$2 AND status='pending_verification'
             AND NOT EXISTS (SELECT FROM platform_operators WHERE user_id=users.id)",
    )
    .bind(user)
    .bind(email)
    .execute(connection)
    .await
    .map_err(storage)?;
    if deleted.rows_affected() == 1 {
        Ok(true)
    } else {
        Err(unavailable("delete an unconfirmed account", &"it changed"))
    }
}

/// The account that this identifier signs in to.
pub(super) async fn owner(
    executor: impl PgExecutor<'_>,
    provider: Provider,
    subject: &str,
) -> Result<Option<Uuid>, Failure> {
    sqlx::query_scalar("SELECT user_id FROM user_identities WHERE provider=$1 AND subject=$2")
        .bind(provider.id())
        .bind(subject)
        .fetch_optional(executor)
        .await
        .map_err(|error| unavailable("look for a connection", &error))
}

/// Whether this account exists because of this identifier. Then what the provider confirms decides
/// about every sign-in; for any other account it only stands in for the password.
pub(super) async fn came_with(
    executor: impl PgExecutor<'_>,
    user: Uuid,
    provider: Provider,
    subject: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM user_origins WHERE user_id=$1 AND provider=$2 AND subject=$3)",
    )
    .bind(user)
    .bind(provider.id())
    .bind(subject)
    .fetch_one(executor)
    .await
}

/// Authorizes signing in without the provider the account came from: with a password, a passkey or
/// another provider. Accounts that registered here always may. A company account never may, and
/// others only while something still lets them in.
pub(in crate::api::handlers::auth) async fn own_sign_in_allowed(
    executor: impl PgExecutor<'_>,
    user: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT own_sign_in_allowed($1)")
        .bind(user)
        .fetch_one(executor)
        .await
}

/// Whether the account has neither a password nor a passkey.
pub(super) async fn has_no_credential(
    executor: impl PgExecutor<'_>,
    user: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM users u WHERE u.id=$1 AND u.opaque_registration_record IS NULL
             AND NOT EXISTS(SELECT FROM passkeys WHERE user_id=u.id))",
    )
    .bind(user)
    .fetch_one(executor)
    .await
}

/// Whether nothing is left that signs this account in: no password, passkey or connection to a
/// provider that is on.
pub(super) async fn nothing_signs_in(
    connection: &mut PgConnection,
    user: Uuid,
) -> Result<bool, sqlx::Error> {
    Ok(has_no_credential(&mut *connection, user).await?
        && !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT FROM user_identities i JOIN identity_providers p USING (provider)
                 WHERE i.user_id=$1 AND p.enabled)",
        )
        .bind(user)
        .fetch_one(connection)
        .await?)
}

/// Locks the accounts that [`confirm`] will change, if this account gets a new address: itself, and an
/// unconfirmed signup that has the address. Call it before anything else is locked.
pub(super) async fn prepare(
    connection: &mut PgConnection,
    provider: Provider,
    subject: &str,
    user: Uuid,
    address: &Address,
) -> Result<(), Failure> {
    let follows: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM users u JOIN user_origins o ON o.user_id=u.id
             WHERE u.id=$1 AND o.provider=$2 AND o.subject=$3
                 AND u.email<>$4::citext AND u.opaque_registration_record IS NULL)",
    )
    .bind(user)
    .bind(provider.id())
    .bind(subject)
    .bind(&address.email)
    .fetch_one(&mut *connection)
    .await
    .map_err(|error| unavailable("look for a new address", &error))?;
    if !follows {
        return Ok(());
    }
    let mut accounts = vec![user];
    if let Some((unconfirmed, true)) = holder(connection, &address.email).await? {
        accounts.push(unconfirmed);
    }
    lock_accounts(connection, &accounts).await
}

/// Stores what the provider confirms now. The caller holds the lock of the account and called
/// [`prepare`] before it locked anything.
///
/// The address of the account follows while it has no password. With one it stays, because it is a
/// part of the password's proof. Returns whether the address can be used here.
pub(super) async fn confirm(
    connection: &mut PgConnection,
    policy: &Policy,
    user: Uuid,
    address: &Address,
) -> Result<bool, Failure> {
    let storage = |error: sqlx::Error| unavailable("store a confirmed address", &error);
    let follows: bool = sqlx::query_scalar(
        "SELECT email<>$2::citext AND opaque_registration_record IS NULL FROM users WHERE id=$1",
    )
    .bind(user)
    .bind(&address.email)
    .fetch_one(&mut *connection)
    .await
    .map_err(storage)?;
    if follows {
        if !policy.accepts_from_provider(&address.email)
            || !free(connection, &address.email).await?
        {
            return Ok(false);
        }
        sqlx::query("UPDATE users SET email=$2,email_verified_at=NOW() WHERE id=$1")
            .bind(user)
            .bind(&address.email)
            .execute(&mut *connection)
            .await
            .map_err(storage)?;
    }
    sqlx::query(
        "UPDATE user_origins SET address=$2,organization=$3,confirmed_at=NOW()
         WHERE user_id=$1 AND (NOT company OR $3 IS NOT NULL)",
    )
    .bind(user)
    .bind(&address.email)
    .bind(&address.organization)
    .execute(connection)
    .await
    .map(|updated| updated.rows_affected() == 1)
    .map_err(storage)
}

/// Authorizes entering: the provider's settings, a rule, or a permission of an operator for this
/// person must allow it now. Bind rules only for hosts. On refusal the caller rolls back
/// any binding. A verifier never supplies an organization or binds an address rule.
pub(super) async fn admitted(
    connection: &mut PgConnection,
    user: Uuid,
    description: &Description<'_>,
) -> Result<bool, Failure> {
    let storage = |error: sqlx::Error| unavailable("read who may enter", &error);
    if description.supports_rules() {
        sqlx::query(
            "UPDATE entry_rules r SET subject=o.subject FROM user_origins o
             WHERE o.user_id=$1 AND r.provider=o.provider AND r.kind='address' AND r.value=o.address
                 AND r.subject IS NULL",
        )
        .bind(user)
        .execute(&mut *connection)
        .await
        .map_err(storage)?;
    }
    sqlx::query_scalar("SELECT entry_allowed($1)")
        .bind(user)
        .fetch_one(connection)
        .await
        .map_err(storage)
}

/// Whether an operator named this person: by address, by company, or for one application. Without
/// that only a provider that is open to anyone lets them in, and then the rules for strangers apply
/// too. A verifier can never name a person. Call it after [`admitted`], which ties the rules for the address to the person.
pub(super) async fn named(
    connection: &mut PgConnection,
    user: Uuid,
    description: &Description<'_>,
) -> Result<bool, Failure> {
    if !description.supports_rules() {
        return Ok(false);
    }
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM user_origins o JOIN entry_rules r ON r.provider=o.provider
             LEFT JOIN applications a ON a.id=r.application_id
             WHERE o.user_id=$1
                 AND ((r.kind='address' AND r.value=o.address AND r.subject=o.subject)
                     OR (r.kind='domain' AND r.value=o.organization))
                 AND (r.application_id IS NULL OR (a.disabled_at IS NULL AND a.deleted_at IS NULL)))",
    )
    .bind(user)
    .fetch_one(connection)
    .await
    .map_err(|error| unavailable("read who may enter", &error))
}

/// Whether this account belongs to a company, so that only its provider may sign it in and nothing
/// else may be added that could.
pub(in crate::api::handlers::auth) async fn is_company(
    executor: impl PgExecutor<'_>,
    user: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS(SELECT FROM user_origins WHERE user_id=$1 AND company)")
        .bind(user)
        .fetch_one(executor)
        .await
}

/// How the owner proves who they are. It only helps the page to offer the right thing.
pub(in crate::api::handlers::auth) async fn account_kind(
    executor: impl PgExecutor<'_>,
    user: Uuid,
) -> Result<AccountKind, sqlx::Error> {
    let (password, company): (bool, bool) = sqlx::query_as(
        "SELECT opaque_registration_record IS NOT NULL,
             EXISTS(SELECT FROM user_origins WHERE user_id=users.id AND company)
         FROM users WHERE id=$1",
    )
    .bind(user)
    .fetch_one(executor)
    .await?;
    Ok(match (company, password) {
        (true, _) => AccountKind::Company,
        (false, true) => AccountKind::Password,
        (false, false) => AccountKind::Provider,
    })
}

/// Authorizes the one step that rests on the provider alone: giving an account its first own
/// credential. This very session must have begun with the provider the account came from, not another one that is
/// connected, no longer
/// ago than a password would count, and the account must have neither a password nor a passkey that
/// could confirm it instead. It proves nothing else: the session still counts as never confirmed.
pub(in crate::api::handlers) async fn first_credential_allowed(
    executor: impl PgExecutor<'_>,
    user: Uuid,
    session_hash: &[u8],
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM (
                 SELECT created_at FROM user_sessions
                 WHERE user_id=$1 AND session_hash=$2 AND local_auth_at IS NULL AND from_origin
                 UNION ALL SELECT created_at FROM user_mfa_bootstrap_sessions
                 WHERE user_id=$1 AND session_hash=$2 AND NOT local_auth AND from_origin
                 UNION ALL SELECT created_at FROM user_mfa_challenge_sessions
                 WHERE user_id=$1 AND session_hash=$2 AND NOT local_auth AND from_origin) s,
             user_origins o JOIN users u ON u.id=o.user_id
             WHERE u.id=$1 AND u.status='active' AND u.opaque_registration_record IS NULL
                 AND LEAST(s.created_at,o.confirmed_at)>clock_timestamp()-$3*INTERVAL '1 second'
                 AND NOT EXISTS(SELECT FROM passkeys WHERE user_id=u.id))",
    )
    .bind(user)
    .bind(session_hash)
    .bind(FACTOR_RECENT_AUTH_SECONDS)
    .fetch_one(executor)
    .await
}

/// Runs what a newcomer, an operator and the cleanup do with the rights of the service.
#[cfg(test)]
pub(in crate::api::handlers::auth) async fn exercise(
    pool: &sqlx::PgPool,
    application: Uuid,
    operator: Uuid,
    revision: Uuid,
) -> anyhow::Result<()> {
    use super::rules::{self, Wanted};
    use anyhow::{Context as _, anyhow, ensure};
    let failed = |failure: Failure| anyhow!("{failure:?}");
    let google = Provider::find("google").context("Google")?;
    let description = google.known().context("Google")?;
    let address = Address {
        email: "alice@gmail.com".into(),
        organization: None,
    };
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL ROLE permesi_runtime")
        .execute(&mut *tx)
        .await?;
    let wanted = Wanted::of(google, &description.answers_for, &address.email)
        .map_err(|refused| anyhow!("{refused:?}"))?;
    let rule = rules::add(&mut tx, Some(application), operator, &wanted)
        .await?
        .map_err(|refused| anyhow!("{refused:?}"))?;
    let policy = Policy::development();
    let created = create(&mut tx, &policy, google, "1", &address, revision, None).await;
    let Created::Account(user) = created.map_err(failed)? else {
        anyhow::bail!("no account");
    };
    ensure!(admitted(&mut tx, user, description).await.map_err(failed)?);
    ensure!(
        confirm(&mut tx, &policy, user, &address)
            .await
            .map_err(failed)?
    );
    sqlx::query("INSERT INTO user_sessions (user_id,session_hash,expires_at) VALUES ($1,$2,NOW()+INTERVAL '1 hour')")
        .bind(user)
        .bind(vec![1_u8; 32])
        .execute(&mut *tx)
        .await?;
    ensure!(rules::remove(&mut tx, Some(application), operator, rule.id).await?);
    let mut attempt = sqlx::Connection::begin(&mut *tx).await?;
    let ended: i64 = sqlx::query_scalar("SELECT end_lost_entry()")
        .fetch_one(&mut *attempt)
        .await?;
    ensure!(ended == 1);
    attempt.rollback().await?;
    let portion = super::lost::end_next(&mut tx, Uuid::nil()).await?;
    ensure!(portion.is_some_and(|portion| portion.people == 1));
    sqlx::query("SELECT cleanup_expired_tokens()")
        .execute(&mut *tx)
        .await?;
    // What decides about a person can't be taken away or rewritten.
    for statement in [
        "DELETE FROM user_origins",
        "UPDATE user_origins SET company=FALSE",
        "UPDATE user_origins SET subject='2'",
        "UPDATE entry_rules SET value='bob@gmail.com'",
        "DELETE FROM entry_rule_audit_log",
    ] {
        let mut attempt = sqlx::Connection::begin(&mut *tx).await?;
        ensure!(
            sqlx::query(statement).execute(&mut *attempt).await.is_err(),
            "{statement}"
        );
        attempt.rollback().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// No verified address can assert a company, even with a plausible hosted-domain claim.
    #[test]
    fn verified_addresses_are_personal_and_need_boolean_proof() {
        use super::super::catalog::Proof;
        let answers = AnswersFor::Verified(Proof::IdToken);
        let email = json!("Person@Partner.Example");
        let read = |proof: Option<&Value>| {
            Address::confirmed(
                &answers,
                Some(&email),
                proof,
                Some(&json!("partner.example")),
            )
        };
        assert_eq!(
            read(Some(&json!(true))),
            Some(Address {
                email: "person@partner.example".into(),
                organization: None,
            })
        );
        assert_eq!(read(None), None);
        for proof in [
            json!(false),
            json!(null),
            json!("true"),
            json!(1),
            json!([true]),
        ] {
            assert_eq!(read(Some(&proof)), None);
        }
    }

    /// Google answers for its own mail and for the accounts of its Workspace customers.
    #[test]
    fn address_counts_only_when_the_provider_answers_for_it() {
        let google = AnswersFor::Hosted {
            own: &["gmail.com"],
        };
        let check = |answers: &AnswersFor, email: Value, verified: Value, hosted: Option<Value>| {
            Address::confirmed(answers, Some(&email), Some(&verified), hosted.as_ref())
                .map(|address| (address.email, address.organization))
        };
        let yes = json!(true);
        let own = |email: &str| Some((email.to_owned(), None));
        assert_eq!(
            check(&google, json!("Alice@Gmail.com"), yes.clone(), None),
            own("alice@gmail.com")
        );
        assert_eq!(
            check(
                &google,
                json!("alice@example.com"),
                yes.clone(),
                Some(json!("Example.com"))
            ),
            Some(("alice@example.com".into(), Some("example.com".into())))
        );
        for (email, verified, hosted) in [
            (json!("alice@example.com"), yes.clone(), None),
            (json!("alice@gmail.com"), json!(false), None),
            (json!("alice@gmail.com"), json!("true"), None),
            (json!("alice@gmail.com.example.com"), yes.clone(), None),
            (json!("alice@gmail.com@example.com"), yes.clone(), None),
            (json!("@gmail.com"), yes.clone(), None),
            (json!(7), yes.clone(), None),
            (json!("alice@example.com"), yes.clone(), Some(json!(""))),
            (
                json!("alice@example.com"),
                yes.clone(),
                Some(json!("not a domain")),
            ),
            (
                json!("alice@example.com"),
                json!(null),
                Some(json!("example.com")),
            ),
        ] {
            assert_eq!(
                check(&google, email.clone(), verified, hosted),
                None,
                "{email}"
            );
        }
        assert_eq!(
            check(
                &AnswersFor::Nobody,
                json!("alice@gmail.com"),
                yes,
                Some(json!("example.com"))
            ),
            None
        );
        assert_eq!(
            Address::confirmed(&google, None, Some(&json!(true)), None),
            None
        );
    }
}
