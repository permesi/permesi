//! Opt-in measurement of one replica under steady load; it is no part of any suite.
//!
//! Flow Overview: register a few accounts and give one real consent, then repeat one workload
//! at a time with a fixed number of people who each start again as soon as they are done. All
//! requests use one replica, so the result is what one process does with its limits.
//!
//! The case fails when a step ends in anything but its expected answer, 429 or 503, and when no
//! step of a kind works. A 503 can be a full limit or a failure, so it has a column of its own.
//! How fast is fast enough depends on the computer, so times are printed and never asserted.
//! The browser's share of a sign-in, a password hash, is part of its time.

use super::{Context, Request, issue};
use crate::{
    client::{Actor, Api, Fixture, LIMITED, PasswordFlow, UNAVAILABLE},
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
    /// A limit answered 429.
    Limited,
    /// The answer was 503: a full limit inside the service, or a failure.
    Unavailable,
    Failed,
}

/// Steps of one kind: how each ended and how long it took.
type Steps = Vec<(Outcome, Duration)>;

/// What one person does over and over.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    SignIn,
    Token,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Workload {
    SignIn,
    Token,
    /// Half of the people do one, half the other. Each kind has its own limit of simultaneous
    /// requests, and both share the database connections.
    Both,
}

impl Workload {
    const fn kind(self, person: usize) -> Kind {
        match self {
            Self::Token => Kind::Token,
            Self::Both if person % 2 == 1 => Kind::Token,
            Self::SignIn | Self::Both => Kind::SignIn,
        }
    }

    const fn name(self, kind: Kind) -> &'static str {
        match (self, kind) {
            (Self::Both, Kind::SignIn) => "both: sign-in",
            (Self::Both, Kind::Token) => "both: token",
            (_, Kind::SignIn) => "sign-in",
            (_, Kind::Token) => "token",
        }
    }
}

/// One workload with one number of people.
struct Phase {
    workload: Workload,
    people: usize,
    seconds: u32,
}

/// Runs every workload with every number of people and prints a line for each kind of step.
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
        "workload       people  done/s     429     503  failed  p50 ms  p95 ms  max ms  busy database sessions (average, most seen)"
    );
    let mut sound = true;
    for people in PEOPLE {
        for workload in [Workload::SignIn, Workload::Token, Workload::Both] {
            let phase = Phase {
                workload,
                people,
                seconds: context.load_seconds,
            };
            // Refused sign-ins leave their start behind, and one network may hold only so many: the
            // phase before would decide this one.
            sqlx::query("DELETE FROM opaque_exchanges")
                .execute(context.pool)
                .await
                .safe("Cannot forget the unfinished sign-ins.")?;
            let (accounts, api, exchange) = (accounts.clone(), anonymous.clone(), exchange.clone());
            sound &= measure(&phase, context.pool, move |person| {
                let (accounts, api, exchange) = (accounts.clone(), api.clone(), exchange.clone());
                async move {
                    if workload.kind(person) == Kind::Token {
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
        sound,
        "Steps under load ended in unexpected answers, or none worked; see the printed table.",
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
        Ok(answer) if answer.status() == StatusCode::TOO_MANY_REQUESTS => Outcome::Limited,
        Ok(answer) if answer.status() == StatusCode::SERVICE_UNAVAILABLE => Outcome::Unavailable,
        Err(failure) if failure.message == LIMITED => Outcome::Limited,
        Err(failure) if failure.message == UNAVAILABLE => Outcome::Unavailable,
        _ => Outcome::Failed,
    }
}

/// Repeats one step until the time is over and prints a line for each kind of step. A step that
/// has begun is finished and counted, and so is the time it takes. False when a step failed or
/// none of a kind worked.
async fn measure<F, Fut>(phase: &Phase, pool: &PgPool, step: F) -> Result<bool>
where
    F: Fn(usize) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Outcome> + Send,
{
    let began = Instant::now();
    let until = began + Duration::from_secs(u64::from(phase.seconds));
    let mut people = JoinSet::new();
    for person in 0..phase.people {
        let step = step.clone();
        let kind = phase.workload.kind(person);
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
            (kind, steps)
        });
    }
    let busy = connections(pool, until).await?;
    let (mut sign_ins, mut tokens) = (Steps::new(), Steps::new());
    while let Some(one) = people.join_next().await {
        let (kind, steps) = one.safe("A load worker stopped.")?;
        match kind {
            Kind::SignIn => sign_ins.extend(steps),
            Kind::Token => tokens.extend(steps),
        }
    }
    let took = began.elapsed();
    let mut sound = true;
    for (kind, steps) in [(Kind::SignIn, sign_ins), (Kind::Token, tokens)] {
        if !steps.is_empty() {
            let summary = Summary::new(&steps);
            summary.print(phase, kind, took, busy)?;
            sound &= summary.sound();
        }
    }
    Ok(sound)
}

/// How the steps of one kind ended. The times are those of the steps that worked.
struct Summary {
    times: Vec<u128>,
    limited: usize,
    unavailable: usize,
    failed: usize,
}

impl Summary {
    fn new(steps: &Steps) -> Self {
        let count = |outcome| steps.iter().filter(|(one, _)| *one == outcome).count();
        let mut times: Vec<_> = steps
            .iter()
            .filter(|(outcome, _)| *outcome == Outcome::Done)
            .map(|(_, time)| time.as_millis())
            .collect();
        times.sort_unstable();
        Self {
            times,
            limited: count(Outcome::Limited),
            unavailable: count(Outcome::Unavailable),
            failed: count(Outcome::Failed),
        }
    }

    const fn sound(&self) -> bool {
        self.failed == 0 && !self.times.is_empty()
    }

    fn print(&self, phase: &Phase, kind: Kind, took: Duration, busy: (f64, i32)) -> Result<()> {
        let done = u32::try_from(self.times.len()).safe("Too many steps.")?;
        println!(
            "{:<13}  {:>6}  {:>6.1}  {:>6}  {:>6}  {:>6}  {:>6}  {:>6}  {:>6}  {:.1}, {}",
            phase.workload.name(kind),
            phase.people,
            f64::from(done) / took.as_secs_f64(),
            self.limited,
            self.unavailable,
            self.failed,
            share(&self.times, 50),
            share(&self.times, 95),
            share(&self.times, 100),
            busy.0,
            busy.1,
        );
        Ok(())
    }
}

/// The time that `percent` of the sorted steps did not exceed.
fn share(sorted: &[u128], percent: usize) -> u128 {
    let rank = (sorted.len() * percent).div_ceil(100);
    sorted
        .get(rank.saturating_sub(1))
        .copied()
        .unwrap_or_default()
}

/// Average and highest number of database sessions of all replicas that worked or held a
/// transaction, seen by looking every few milliseconds. The replicas without load add a few with
/// their background work, so this can be above the maximum of one pool.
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
    use super::{Kind, Outcome, Summary, Workload, share};
    use std::time::Duration;

    #[test]
    fn share_is_the_time_that_most_steps_did_not_exceed() {
        let times: Vec<u128> = (1..=20).collect();
        assert_eq!(share(&times, 50), 10);
        assert_eq!(share(&times, 95), 19);
        assert_eq!(share(&times, 100), 20);
        assert_eq!(share(&[7], 50), 7);
        assert_eq!(share(&[], 95), 0);
    }

    #[test]
    fn summary_counts_refusals_apart_and_needs_a_step_that_worked() {
        let time = Duration::from_millis(3);
        let steps = vec![
            (Outcome::Done, time),
            (Outcome::Limited, time),
            (Outcome::Limited, time),
            (Outcome::Unavailable, time),
        ];
        let summary = Summary::new(&steps);
        assert_eq!((summary.limited, summary.unavailable), (2, 1));
        assert_eq!(summary.times, [3]);
        assert!(summary.sound());
        assert!(!Summary::new(&vec![(Outcome::Unavailable, time)]).sound());
        assert!(!Summary::new(&vec![(Outcome::Done, time), (Outcome::Failed, time)]).sound());
    }

    #[test]
    fn both_gives_half_of_the_people_each_kind() {
        let tokens = (0..16)
            .filter(|person| Workload::Both.kind(*person) == Kind::Token)
            .count();
        assert_eq!(tokens, 8);
    }
}
