//! Opt-in measurement of one replica under steady load; it is no part of any suite.
//!
//! Flow Overview: register a few accounts and give one real consent, then repeat one workload
//! at a time with a fixed number of people who each start again as soon as they are done. All
//! requests use one replica, so the result is what one process does with its limits.
//!
//! The case fails when a step ends in anything but its expected answer or a refusal by a limit.
//! How fast is fast enough depends on the computer, so times are printed and never asserted.
//! The browser's share of a sign-in, a password hash, is part of its time.

use super::{Context, Request, issue};
use crate::{
    client::{Actor, Api, Fixture, PasswordFlow, REFUSED, refused},
    error::{Failure, Result, Safe, check},
};
use reqwest::{Method, StatusCode};
use sqlx::PgPool;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::task::JoinSet;
use url::Url;

/// More accounts than one would do, so that rows of a single account are not what limits it.
const ACCOUNTS: usize = 16;
/// People at once: as many as the default limit of simultaneous requests of one kind, as many as
/// both kinds together, and far more.
const PEOPLE: [usize; 3] = [8, 16, 32];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Done,
    /// A limit answered 429 or 503.
    Refused,
    Failed,
}

/// Steps of one workload: how each ended and how long it took.
type Steps = Vec<(Outcome, Duration)>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Workload {
    SignIn,
    Token,
    /// Half of the people do one, half the other. Each kind has its own limit of simultaneous
    /// requests, and both share the database connections.
    Both,
}

impl Workload {
    const fn name(self) -> &'static str {
        match self {
            Self::SignIn => "sign-in",
            Self::Token => "token",
            Self::Both => "both",
        }
    }
}

/// One workload with one number of people.
struct Phase {
    workload: Workload,
    people: usize,
    seconds: u32,
}

/// Runs every workload with every number of people and prints one line for each.
pub async fn steady(context: &mut Context<'_>, fixture: &Fixture) -> Result<()> {
    context.gateway.replica_a();
    let anonymous = Api::anonymous(context.api.origin.clone(), context.api.client.clone());
    let mut accounts = Vec::with_capacity(ACCOUNTS);
    for _ in 0..ACCOUNTS {
        accounts.push(Actor::signup(&anonymous, &context.infrastructure.mail).await?);
    }
    let accounts = Arc::new(accounts);
    // The consent is remembered, so the codes that follow need no browser.
    let request = Request::new(context, fixture)?;
    issue(context, &request).await?;
    let exchange = Arc::new(Exchange {
        owner: context.api.clone(),
        anonymous: anonymous.clone(),
        client: fixture.app()?.public.client_id.to_string(),
        callback: context.gateway.callback.clone(),
        request,
    });

    println!(
        "workload  people  done/s  refused  failed  p50 ms  p95 ms  max ms  connections in use (average, most)"
    );
    let mut failed = 0;
    for people in PEOPLE {
        for workload in [Workload::SignIn, Workload::Token, Workload::Both] {
            let phase = Phase {
                workload,
                people,
                seconds: context.load_seconds,
            };
            let (accounts, api, exchange) = (accounts.clone(), anonymous.clone(), exchange.clone());
            failed += measure(&phase, context.pool, move |person| {
                let (accounts, api, exchange) = (accounts.clone(), api.clone(), exchange.clone());
                async move {
                    if workload == Workload::Token
                        || (workload == Workload::Both && person % 2 == 1)
                    {
                        return exchange.run().await;
                    }
                    match accounts.get(person % ACCOUNTS) {
                        Some(actor) => sign_in(actor, &api).await,
                        None => Outcome::Failed,
                    }
                }
            })
            .await?;
        }
    }
    check(
        failed == 0,
        "Steps under load ended in unexpected answers; see the printed table.",
    )
}

/// Four requests: the start and finish of the password login, each with an admission token.
async fn sign_in(actor: &Actor, api: &Api) -> Outcome {
    let answer = async {
        let proof = actor.password_proof(api, PasswordFlow::Login).await?;
        proof.finish(api).await
    };
    outcome(&answer.await, StatusCode::NO_CONTENT)
}

/// What an application does when somebody who is signed in opens it.
struct Exchange {
    owner: Api,
    anonymous: Api,
    client: String,
    callback: String,
    request: Request,
}

impl Exchange {
    /// Two requests: a code for a remembered consent, and the tokens for that code.
    async fn run(&self) -> Outcome {
        let path = format!(
            "/authorize?{}",
            self.request.url.query().unwrap_or_default()
        );
        let answer = self.owner.response(Method::GET, &path, None).await;
        let authorized = outcome(&answer, StatusCode::SEE_OTHER);
        if authorized != Outcome::Done {
            return authorized;
        }
        let Some(code) = answer.ok().as_ref().and_then(code) else {
            return Outcome::Failed;
        };
        let fields = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("client_id", self.client.as_str()),
            ("redirect_uri", self.callback.as_str()),
            ("code_verifier", self.request.verifier.as_str()),
        ];
        outcome(&self.anonymous.token(&fields, None).await, StatusCode::OK)
    }
}

/// Reads the code from the redirect; it is used at once and never printed.
fn code(answer: &reqwest::Response) -> Option<String> {
    let target = answer.headers().get(reqwest::header::LOCATION)?;
    let target = Url::parse(target.to_str().ok()?).ok()?;
    target
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
}

fn outcome(answer: &Result<reqwest::Response>, expected: StatusCode) -> Outcome {
    match answer {
        Ok(answer) if answer.status() == expected => Outcome::Done,
        Ok(answer) if refused(answer.status()) => Outcome::Refused,
        Err(failure) if failure.message == REFUSED => Outcome::Refused,
        _ => Outcome::Failed,
    }
}

/// Repeats one step until the time is over, prints the result and returns how many steps failed.
async fn measure<F, Fut>(phase: &Phase, pool: &PgPool, step: F) -> Result<usize>
where
    F: Fn(usize) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Outcome> + Send,
{
    let until = Instant::now() + Duration::from_secs(u64::from(phase.seconds));
    let mut people = JoinSet::new();
    for person in 0..phase.people {
        let step = step.clone();
        people.spawn(async move {
            let mut steps = Steps::new();
            while Instant::now() < until {
                let started = Instant::now();
                let outcome = step(person).await;
                steps.push((outcome, started.elapsed()));
                if outcome != Outcome::Done {
                    // A client that is refused waits before it tries again.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            steps
        });
    }
    let (average, most) = connections(pool, until).await?;
    let mut steps = Steps::new();
    while let Some(one) = people.join_next().await {
        steps.extend(one.safe("A load worker stopped.")?);
    }
    let count = |outcome| steps.iter().filter(|(one, _)| *one == outcome).count();
    let (done, failed) = (count(Outcome::Done), count(Outcome::Failed));
    let mut times: Vec<_> = steps
        .iter()
        .filter(|(outcome, _)| *outcome == Outcome::Done)
        .map(|(_, time)| time.as_millis())
        .collect();
    times.sort_unstable();
    let rate =
        f64::from(u32::try_from(done).safe("Too many steps.")?) / f64::from(phase.seconds.max(1));
    println!(
        "{:<8}  {:>6}  {rate:>6.1}  {:>7}  {failed:>6}  {:>6}  {:>6}  {:>6}  {average:.1}, {most}",
        phase.workload.name(),
        phase.people,
        count(Outcome::Refused),
        share(&times, 50),
        share(&times, 95),
        share(&times, 100),
    );
    Ok(failed)
}

/// The time that `percent` of the sorted steps did not exceed.
fn share(sorted: &[u128], percent: usize) -> u128 {
    let rank = (sorted.len() * percent).div_ceil(100);
    sorted
        .get(rank.saturating_sub(1))
        .copied()
        .unwrap_or_default()
}

/// Average and highest number of the services' connections that worked or held a transaction.
/// The other replicas are idle, so these belong to the one under load.
async fn connections(pool: &PgPool, until: Instant) -> Result<(f64, i32)> {
    let (mut sum, mut samples, mut most) = (0.0, 0.0, 0);
    while Instant::now() < until {
        let used: i32 = sqlx::query_scalar(
            "SELECT count(*)::int FROM pg_stat_activity WHERE datname = 'permesi' AND backend_type = 'client backend' AND usename <> 'postgres' AND state <> 'idle'",
        )
        .fetch_one(pool)
        .await
        .safe("Cannot count the connections in use.")?;
        sum += f64::from(used);
        samples += 1.0;
        most = most.max(used);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    if samples < 1.0 {
        return Err(Failure::harness("The connections were never counted."));
    }
    Ok((sum / samples, most))
}

#[cfg(test)]
mod tests {
    use super::share;

    #[test]
    fn share_is_the_time_that_most_steps_did_not_exceed() {
        let times: Vec<u128> = (1..=20).collect();
        assert_eq!(share(&times, 50), 10);
        assert_eq!(share(&times, 95), 19);
        assert_eq!(share(&times, 100), 20);
        assert_eq!(share(&[7], 50), 7);
        assert_eq!(share(&[], 95), 0);
    }
}
