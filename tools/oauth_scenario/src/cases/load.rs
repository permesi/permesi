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

use super::{Context, Request, issue, machines::Machine};
use crate::{
    client::{Actor, Api, Fixture, LIMITED, PasswordFlow, UNAVAILABLE},
    error::{Failure, Result, Safe, check},
    passkey::Passkey,
};
use reqwest::{Method, StatusCode};
use sqlx::PgPool;
use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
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
    Passkey,
    Token,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Workload {
    SignIn,
    Token,
    /// Half of the people do one, half the other. Each kind has its own limit of simultaneous
    /// requests, and both share the database connections.
    Both,
    /// A third each: passwords, passkeys and tokens.
    All,
}

impl Workload {
    const fn kind(self, person: usize) -> Kind {
        match self {
            Self::Token => Kind::Token,
            Self::All if person % 3 == 1 => Kind::Token,
            Self::All if person % 3 == 2 => Kind::Passkey,
            Self::Both if person % 2 == 1 => Kind::Token,
            Self::SignIn | Self::Both | Self::All => Kind::SignIn,
        }
    }

    const fn name(self, kind: Kind) -> &'static str {
        match (self, kind) {
            (Self::Both, Kind::SignIn) => "both: sign-in",
            (Self::Both, Kind::Token) => "both: token",
            (Self::All, Kind::SignIn) => "all: password",
            (Self::All, Kind::Token) => "all: token",
            (_, Kind::Passkey) => "all: passkey",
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

/// Programs that renew their tokens in the same second, as after an outage.
const MACHINES: usize = 1000;
/// Connections of somebody who sends a flood.
const CONNECTIONS: usize = 32;
/// The pause of a connection for about 200 requests a second with all of them.
const PACE: Duration = Duration::from_millis(160);
/// How long a machine may need for a token when all come at once behind one address.
const LONGEST_RENEWAL: Duration = Duration::from_mins(20);
const HEADER: &str = "workload       people  done/s     429     503  failed  p50 ms  p95 ms  p99 ms  max ms  busy database sessions (average, most seen)";

/// The accounts and the remembered consent that all workloads use.
struct People {
    accounts: Arc<Vec<Actor>>,
    /// One for each account, or none when no workload uses them.
    passkeys: Arc<Vec<Passkey>>,
    anonymous: Api,
    exchange: Arc<Exchange>,
}

impl People {
    async fn new(context: &mut Context<'_>, fixture: &Fixture) -> Result<Self> {
        context.gateway.replica_a();
        let anonymous = Api::anonymous(context.api.origin.clone(), context.api.client.clone());
        let mut accounts = Vec::with_capacity(ACCOUNTS);
        for _ in 0..ACCOUNTS {
            accounts.push(Actor::signup(&anonymous, &context.infrastructure.mail).await?);
        }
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
        Ok(Self {
            accounts: Arc::new(accounts),
            passkeys: Arc::default(),
            anonymous,
            exchange,
        })
    }

    async fn with_passkeys(mut self) -> Result<Self> {
        let key = Passkey::key()?;
        let mut passkeys = Vec::with_capacity(ACCOUNTS);
        for actor in self.accounts.iter() {
            passkeys.push(Passkey::register(actor, &self.anonymous, key.clone()).await?);
        }
        self.passkeys = Arc::new(passkeys);
        Ok(self)
    }

    async fn measure(&self, pool: &PgPool, phase: &Phase) -> Result<bool> {
        // Refused sign-ins leave their start behind, and one network may hold only so many: the
        // phase before would decide this one.
        sqlx::query("DELETE FROM opaque_exchanges")
            .execute(pool)
            .await
            .safe("Cannot forget the unfinished sign-ins.")?;
        let (accounts, passkeys, api, exchange) = (
            self.accounts.clone(),
            self.passkeys.clone(),
            self.anonymous.clone(),
            self.exchange.clone(),
        );
        let workload = phase.workload;
        measure(phase, pool, move |person| {
            let (accounts, passkeys) = (accounts.clone(), passkeys.clone());
            let (api, exchange) = (api.clone(), exchange.clone());
            let account = person % ACCOUNTS;
            async move {
                match workload.kind(person) {
                    Kind::Token => exchange.run().await,
                    Kind::SignIn => match accounts.get(account) {
                        Some(actor) => sign_in(actor, &api).await,
                        None => Outcome::Failed,
                    },
                    Kind::Passkey => match passkeys.get(account) {
                        Some(passkey) => {
                            outcome(&passkey.sign_in(&api).await, StatusCode::NO_CONTENT)
                        }
                        None => Outcome::Failed,
                    },
                }
            }
        })
        .await
    }
}

/// Runs every workload with every number of people and prints a line for each kind of step.
pub async fn steady(context: &mut Context<'_>, fixture: &Fixture) -> Result<()> {
    let everybody = People::new(context, fixture).await?;
    println!("{HEADER}");
    let mut sound = true;
    for people in PEOPLE {
        for workload in [Workload::SignIn, Workload::Token, Workload::Both] {
            let phase = Phase {
                workload,
                people,
                seconds: context.load_seconds,
            };
            sound &= everybody.measure(context.pool, &phase).await?;
        }
    }
    check(
        sound,
        "Steps under load ended in unexpected answers, or none worked; see the printed table.",
    )
}

/// Do people notice machines? Three rounds of 16 people alone, while a thousand machines renew at
/// once, and while somebody sends floods. Every program has an address of
/// its own, so that only the budgets of the replica hold them back.
pub async fn machines(context: &mut Context<'_>, fixture: &Fixture) -> Result<()> {
    let everybody = People::new(context, fixture).await?.with_passkeys().await?;
    let app = fixture.app()?;
    let mut machines = Vec::with_capacity(MACHINES);
    for _ in 0..MACHINES {
        machines.push(Machine::create(context.manager, app, 0).await?);
    }
    let programs = Programs {
        machines: Arc::new(machines),
        api: everybody.anonymous.clone(),
        scope: app.scopes.first().cloned().unwrap_or_default(),
    };
    let phase = Phase {
        workload: Workload::All,
        people: 16,
        seconds: context.load_seconds,
    };
    let mut sound = true;
    for round in 1..=3 {
        println!("round {round}, people alone\n{HEADER}");
        sound &= everybody.measure(context.pool, &phase).await?;

        println!("round {round}, {MACHINES} machines renew at once\n{HEADER}");
        let renewals = programs.renew(address);
        sound &= everybody.measure(context.pool, &phase).await?;
        print_renewals(renewals).await?;

        for flood in [Flood::PacedSecrets, Flood::Secrets, Flood::Nowhere] {
            println!("round {round}, {}\n{HEADER}", flood.name());
            let (running, answers) = programs.flood(flood);
            sound &= everybody.measure(context.pool, &phase).await?;
            drop(running);
            println!(
                "flood: {} times 401, {} other answers",
                answers.0.load(Ordering::Relaxed),
                answers.1.load(Ordering::Relaxed)
            );
        }
    }
    println!("{MACHINES} machines behind one address renew at once, nobody else");
    print_renewals(programs.renew(|_| address(0))).await?;
    check(
        sound,
        "Steps under load ended in unexpected answers, or none worked; see the printed table.",
    )
}

/// An address of its own for each program, from the range for measurements.
fn address(index: usize) -> Option<Ipv4Addr> {
    let host = u32::try_from(index).ok()?.checked_add(1)?;
    Some(Ipv4Addr::from(
        u32::from(Ipv4Addr::new(198, 18, 0, 0)).checked_add(host)?,
    ))
}

type Renewals = JoinSet<Result<(Duration, u32)>>;

/// The machines of a measurement and what they ask for.
struct Programs {
    machines: Arc<Vec<Machine>>,
    api: Api,
    scope: String,
}

impl Programs {
    /// Every machine asks for a token at once.
    fn renew(&self, address: fn(usize) -> Option<Ipv4Addr>) -> Renewals {
        let mut renewals = JoinSet::new();
        for index in 0..self.machines.len() {
            let (machines, api, scope) =
                (self.machines.clone(), self.api.clone(), self.scope.clone());
            renewals.spawn(async move {
                let machine = machines
                    .get(index)
                    .ok_or_else(|| Failure::harness("Missing machine."))?;
                renew(machine, address(index), &api, &scope).await
            });
        }
        renewals
    }

    /// Somebody with many addresses, until the set is dropped. Counts the answers 401, for which
    /// Permesi compared a secret, and all others.
    fn flood(&self, kind: Flood) -> (JoinSet<()>, Arc<(AtomicU64, AtomicU64)>) {
        let answers = Arc::new((AtomicU64::new(0), AtomicU64::new(0)));
        let mut flood = JoinSet::new();
        for index in 0..CONNECTIONS {
            let (machines, api, scope) =
                (self.machines.clone(), self.api.clone(), self.scope.clone());
            let answers = answers.clone();
            flood.spawn(async move {
                // The secret of the next machine: the right form, and wrong for this one.
                while let (Some(machine), Some(other)) =
                    (machines.get(index), machines.get(index + 1))
                {
                    let answer = if kind == Flood::Nowhere {
                        api.response(Method::GET, "/v1/nowhere", None).await
                    } else {
                        machine.ask_with(other, address(index), &api, &scope).await
                    };
                    let count = match answer.map(|answer| answer.status()) {
                        Ok(StatusCode::UNAUTHORIZED) => &answers.0,
                        _ => &answers.1,
                    };
                    count.fetch_add(1, Ordering::Relaxed);
                    if kind == Flood::PacedSecrets {
                        tokio::time::sleep(PACE).await;
                    }
                }
            });
        }
        (flood, answers)
    }
}

/// What somebody sends who wants to be in the way.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flood {
    /// Wrong secrets, about 200 a second: more than the budget of a replica, and no work beside it.
    PacedSecrets,
    /// Wrong secrets, each connection as fast as Permesi answers.
    Secrets,
    /// The same for an address that doesn't exist, to tell what any flood costs on this computer.
    Nowhere,
}

impl Flood {
    const fn name(self) -> &'static str {
        match self {
            Self::PacedSecrets => "200 wrong secrets a second",
            Self::Secrets => "32 connections try wrong secrets without a pause",
            Self::Nowhere => "32 connections ask for a missing page without a pause",
        }
    }
}

async fn print_renewals(mut renewals: Renewals) -> Result<()> {
    let mut times = Vec::with_capacity(MACHINES);
    let mut requests = 0;
    while let Some(renewal) = renewals.join_next().await {
        let (time, needed) = renewal.safe("A machine stopped.")??;
        times.push(time.as_millis());
        requests += needed;
    }
    times.sort_unstable();
    println!(
        "machines: half have a token after {} ms, all after {} ms, with {requests} requests",
        share(&times, 50),
        share(&times, 100)
    );
    Ok(())
}

/// Asks until there is a token, with the pauses of vmagent: a second, doubled up to a minute, and
/// each up to a tenth longer.
async fn renew(
    machine: &Machine,
    address: Option<Ipv4Addr>,
    api: &Api,
    scope: &str,
) -> Result<(Duration, u32)> {
    let started = Instant::now();
    let mut pause = Duration::from_secs(1);
    let mut requests = 1;
    while started.elapsed() < LONGEST_RENEWAL {
        let answer = machine.ask_with(machine, address, api, scope).await?;
        let status = answer.status();
        if status == StatusCode::OK {
            return Ok((started.elapsed(), requests));
        }
        check(
            matches!(
                status,
                StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
            ),
            "A machine was refused under load.",
        )?;
        requests += 1;
        let longer = rand::random_range(0.0..0.1);
        tokio::time::sleep(pause.mul_f64(1.0 + longer)).await;
        pause = (pause * 2).min(Duration::from_secs(60));
    }
    Err(Failure::assertion("A machine got no token under load."))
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
    let (mut sign_ins, mut passkeys, mut tokens) = (Steps::new(), Steps::new(), Steps::new());
    while let Some(one) = people.join_next().await {
        let (kind, steps) = one.safe("A load worker stopped.")?;
        match kind {
            Kind::SignIn => sign_ins.extend(steps),
            Kind::Passkey => passkeys.extend(steps),
            Kind::Token => tokens.extend(steps),
        }
    }
    let took = began.elapsed();
    let mut sound = true;
    for (kind, steps) in [
        (Kind::SignIn, sign_ins),
        (Kind::Passkey, passkeys),
        (Kind::Token, tokens),
    ] {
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
            "{:<13}  {:>6}  {:>6.1}  {:>6}  {:>6}  {:>6}  {:>6}  {:>6}  {:>6}  {:>6}  {:.1}, {}",
            phase.workload.name(kind),
            phase.people,
            f64::from(done) / took.as_secs_f64(),
            self.limited,
            self.unavailable,
            self.failed,
            share(&self.times, 50),
            share(&self.times, 95),
            share(&self.times, 99),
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
