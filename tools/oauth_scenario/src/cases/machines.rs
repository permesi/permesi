//! A machine that writes metrics through a real gateway, as an operator would build it.
//!
//! Flow Overview: vmagent gets tokens for a machine and writes through Envoy to `VictoriaMetrics`.
//! Envoy has the filters that Envoy Gateway makes of a `SecurityPolicy` with a JWT provider and an
//! authorization rule: signature, issuer, audience, scope and `principal_kind`. A small service
//! between Envoy and the store notes the identity that Envoy hands on. Numbered samples show at the
//! end that none was lost and none came twice.
//!
//! The case is opt-in, because it pulls three images and waits for tokens to expire. It prints how
//! long each change took. Tokens and secrets are never printed.

use super::{Context, Request, issue};
use crate::{
    client::{Api, Application, Fixture, text_field},
    error::{Failure, Result, Safe, check},
    podman::Podman,
    process::output,
    services::StopMode,
};
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Uri, header},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    net::Ipv4Addr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use test_support::port::Held;
use tokio::time::sleep;
use uuid::Uuid;

mod envoy;
mod openbao;

const ENVOY_IMAGE: &str = "docker.io/envoyproxy/envoy:v1.39.6";
const VMAGENT_IMAGE: &str = "docker.io/victoriametrics/vmagent:v1.159.0";
const STORE_IMAGE: &str = "docker.io/victoriametrics/victoria-metrics:v1.159.0";
/// How long Envoy keeps the published keys. A new key has to wait longer before it signs.
const ENVOY_KEY_SECONDS: i64 = 10;
/// Envoy accepts a token for so long after its end, and has no setting for it in Envoy Gateway.
const ENVOY_TOLERANCE: i64 = 60;
const IDENTITY: &str = "x-identity";

/// Tries every rule of the gateway and every change of a machine while metrics are written.
pub async fn gateway(context: &mut Context<'_>, fixture: &Fixture) -> Result<()> {
    check(
        context.policy.signing_key_delay > ENVOY_KEY_SECONDS,
        "Give new signing keys more time than the gateway keeps the old list: --signing-key-delay-seconds 15.",
    )?;
    context.gateway.replica_a();
    let app = fixture.app()?;
    let other = fixture
        .applications
        .get(1)
        .ok_or_else(|| Failure::harness("The fixture needs a second application."))?;
    let agent = Machine::create(context.manager, app, 0).await?;
    let stack = Stack::start(context, app, &agent).await?;
    let mut series = Series::default();

    refusals(context, fixture, &stack, app, other).await?;
    println!("gateway: every request that the rule does not allow was refused");
    stack.write(&mut series, 5).await?;
    stack.complete(&series).await?;
    check(
        stack.seen()?.identities == BTreeSet::from([agent.subject()]),
        "The store saw another identity than the machine that writes.",
    )?;
    key_change(context, &stack, &mut series).await?;
    let agent = new_secret(context, &stack, &mut series, app, agent, false).await?;
    openbao::start(context, &stack, &agent.secret).await?;
    println!("OpenBao Agent: wrote the secret, and its login can read nothing else");
    let agent = new_secret(context, &stack, &mut series, app, agent, true).await?;
    outage(context, &stack, &mut series).await?;
    check(
        stack.seen()?.identities == BTreeSet::from([agent.subject()]),
        "The store saw another identity than the machine that writes.",
    )?;
    stop(context, &stack, app, agent).await
}

/// One machine with its present secret.
pub(super) struct Machine {
    id: Uuid,
    secret_id: Uuid,
    secret: String,
}

impl Machine {
    /// Creates a machine through the API with one scope of the application, which people can get too.
    pub(super) async fn create(api: &Api, app: &Application, scope: usize) -> Result<Self> {
        let scope = app
            .scopes
            .get(scope)
            .ok_or_else(|| Failure::harness("Missing scope."))?;
        let created: Value = api
            .json(
                Method::POST,
                &format!("{}/machines", app.path),
                Some(json!({
                    "name": format!("Agent {}", Uuid::new_v4().simple()),
                    "scopes": [scope],
                    "shared_with_people": true,
                })),
                StatusCode::CREATED,
            )
            .await?;
        let id = created
            .pointer("/machine/id")
            .and_then(Value::as_str)
            .and_then(|id| id.parse().ok())
            .ok_or_else(|| Failure::assertion("A new machine has no ID."))?;
        let credential = created
            .get("credential")
            .ok_or_else(|| Failure::assertion("A new machine has no secret."))?;
        let (secret_id, secret) = credential_fields(credential)?;
        Ok(Self {
            id,
            secret_id,
            secret,
        })
    }

    fn subject(&self) -> String {
        format!("machine_{}", self.id)
    }

    /// Asks for a token with the client credentials grant.
    pub(super) async fn ask(&self, api: &Api, scope: &str) -> Result<reqwest::Response> {
        self.ask_with(self, None, api, scope).await
    }

    /// The same with the secret of another machine, or from another address.
    pub(super) async fn ask_with(
        &self,
        other: &Self,
        address: Option<Ipv4Addr>,
        api: &Api,
        scope: &str,
    ) -> Result<reqwest::Response> {
        let basic = STANDARD.encode(format!("{}:{}", self.id, other.secret));
        api.token_from(
            address,
            &[("grant_type", "client_credentials"), ("scope", scope)],
            Some(&format!("Basic {basic}")),
        )
        .await
    }

    async fn token(&self, api: &Api, scope: &str) -> Result<String> {
        let answer = self.ask(api, scope).await?;
        check(
            answer.status() == StatusCode::OK,
            "A machine got no token for its own scope.",
        )?;
        let body: Value = answer.json().await.safe("Invalid token answer.")?;
        text_field(&body, "access_token")
    }
}

fn credential_fields(credential: &Value) -> Result<(Uuid, String)> {
    let id = credential
        .pointer("/credential/id")
        .and_then(Value::as_str)
        .and_then(|id| id.parse().ok())
        .ok_or_else(|| Failure::assertion("A secret has no ID."))?;
    Ok((id, text_field(credential, "client_secret")?))
}

/// What the service behind Envoy noted.
#[derive(Clone, Default)]
struct Seen {
    identities: BTreeSet<String>,
    keys: BTreeSet<String>,
}

#[derive(Clone)]
struct Backend {
    seen: Arc<Mutex<Seen>>,
    store: String,
    client: reqwest::Client,
}

/// Hands written metrics on to the store and answers other paths with the identity it was given.
async fn behind(
    State(backend): State<Backend>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, String) {
    let identities: Vec<_> = headers
        .get_all(IDENTITY)
        .iter()
        .map(|value| value.to_str().unwrap_or("unreadable").to_owned())
        .collect();
    let identity = identities.join(",");
    if uri.path() != "/api/v1/write" {
        return (StatusCode::OK, identity);
    }
    let key = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| part(value.trim_start_matches("Bearer "), 0))
        .and_then(|header| header.get("kid")?.as_str().map(str::to_owned));
    if let Ok(mut seen) = backend.seen.lock() {
        seen.identities.insert(identity);
        seen.keys.extend(key);
    }
    let mut request = backend
        .client
        .post(format!("{}/api/v1/write", backend.store));
    for (name, value) in &headers {
        if name.as_str().starts_with("content-") && name != header::CONTENT_LENGTH
            || name.as_str().starts_with("x-prometheus-")
        {
            request = request.header(name, value);
        }
    }
    match request.body(body).send().await {
        Ok(answer) => (answer.status(), String::new()),
        Err(_) => (StatusCode::BAD_GATEWAY, String::new()),
    }
}

/// Reads one part of a JWT without checking it.
fn part(token: &str, index: usize) -> Option<Value> {
    let bytes = URL_SAFE_NO_PAD.decode(token.split('.').nth(index)?).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// The numbered samples that were given to vmagent.
#[derive(Default)]
struct Series {
    last: u64,
}

/// Envoy, vmagent, the store and the service between them.
struct Stack {
    client: reqwest::Client,
    envoy: String,
    agent: String,
    store: String,
    /// The file with the secret. Programs get its directory, because the Agent replaces the file.
    secret: PathBuf,
    seen: Arc<Mutex<Seen>>,
    server: tokio::task::JoinHandle<std::io::Result<()>>,
    /// Ports of the three containers, which use the network of the host.
    _ports: [Held; 3],
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Stack {
    async fn start(context: &mut Context<'_>, app: &Application, agent: &Machine) -> Result<Self> {
        let scope = app
            .scopes
            .first()
            .ok_or_else(|| Failure::harness("Missing scope."))?;
        std::fs::create_dir(context.private.0.join("machine"))
            .safe("Cannot create the directory of the secret.")?;
        let secret = context
            .private
            .write("machine/secret", agent.secret.as_bytes())?;
        let ca = context.private.0.join("ca.pem");
        let pem = std::fs::read_to_string(&ca).safe("Cannot read the test CA.")?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .safe("Cannot configure the gateway client.")?;
        let ports = [port()?, port()?, port()?];
        let [envoy, vmagent, store] = [&ports[0], &ports[1], &ports[2]].map(Held::number);
        let seen = Arc::new(Mutex::new(Seen::default()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .safe("Cannot bind the service behind the gateway.")?;
        let behind_port = listener
            .local_addr()
            .safe("Cannot read a listener port.")?
            .port();
        let backend = Backend {
            seen: seen.clone(),
            store: address(store),
            client: client.clone(),
        };
        let server = tokio::spawn(async move {
            axum::serve(listener, Router::new().fallback(behind).with_state(backend)).await
        });
        let stack = Self {
            client,
            envoy: address(envoy),
            agent: address(vmagent),
            store: address(store),
            secret,
            seen,
            server,
            _ports: ports,
        };
        let config = envoy::config(&envoy::Gateway {
            port: envoy,
            behind: behind_port,
            issuer: &context.api.origin,
            ca: &pem,
            audience: &app.resource.audience,
            scope,
            key_seconds: ENVOY_KEY_SECONDS,
        })?;
        run(
            context.engine,
            "store",
            &[],
            STORE_IMAGE,
            &[
                format!("-httpListenAddr=127.0.0.1:{store}"),
                "-storageDataPath=/tmp/store".into(),
            ],
        )
        .await?;
        // As root of the container, which is the user who runs it, because of the private files.
        run(
            context.engine,
            "envoy",
            &["--env".into(), "ENVOY_UID=0".into()],
            ENVOY_IMAGE,
            // Two runs on one host share its network, and with it the socket for hot restarts.
            &[
                "--disable-hot-restart".into(),
                "--config-yaml".into(),
                config,
            ],
        )
        .await?;
        stack.start_agent(context, agent, scope, vmagent).await?;
        for ready in [
            format!("{}/health", stack.store),
            format!("{}/health", stack.agent),
            format!("{}/open", stack.envoy),
        ] {
            stack.ready(&ready).await?;
        }
        Ok(stack)
    }

    /// vmagent with the options that the guide shows, and the private CA as the trust store.
    async fn start_agent(
        &self,
        context: &mut Context<'_>,
        agent: &Machine,
        scope: &str,
        port: u16,
    ) -> Result<()> {
        let ca = context.private.0.join("ca.pem");
        run(
            context.engine,
            "vmagent",
            &[
                "--volume".into(),
                format!("{}:/run/permesi/ca.pem:ro,z", ca.display()),
                "--volume".into(),
                format!("{}:/run/machine:ro,z", self.directory()),
                "--env".into(),
                "SSL_CERT_FILE=/run/permesi/ca.pem".into(),
            ],
            VMAGENT_IMAGE,
            &[
                format!("-httpListenAddr=127.0.0.1:{port}"),
                format!("-remoteWrite.url={}/api/v1/write", self.envoy),
                format!("-remoteWrite.oauth2.clientID={}", agent.id),
                "-remoteWrite.oauth2.clientSecretFile=/run/machine/secret".into(),
                format!("-remoteWrite.oauth2.tokenUrl={}/token", context.api.origin),
                format!("-remoteWrite.oauth2.scopes={scope}"),
                "-remoteWrite.tmpDataPath=/tmp/vmagent".into(),
            ],
        )
        .await
    }

    fn directory(&self) -> String {
        self.secret
            .parent()
            .unwrap_or(&self.secret)
            .display()
            .to_string()
    }

    async fn ready(&self, url: &str) -> Result<()> {
        for _ in 0..120 {
            if let Ok(answer) = self.client.get(url).send().await
                && answer.status() == StatusCode::OK
            {
                return Ok(());
            }
            sleep(Duration::from_millis(500)).await;
        }
        Err(Failure::infrastructure(
            "The gateway, vmagent or the store did not become ready.",
        ))
    }

    /// Sends one request through Envoy, with a forged identity. Returns the status and the identity
    /// that arrived behind it.
    async fn probe(&self, path: &str, token: Option<&str>) -> Result<(u16, String)> {
        let mut request = self
            .client
            .get(format!("{}{path}", self.envoy))
            .header(IDENTITY, "forged");
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let answer = request.send().await.safe("The gateway did not answer.")?;
        let status = answer.status().as_u16();
        let body = answer.text().await.safe("Unreadable gateway answer.")?;
        Ok((status, if status == 200 { body } else { String::new() }))
    }

    /// Gives vmagent one numbered sample a second.
    async fn write(&self, series: &mut Series, seconds: u32) -> Result<()> {
        for _ in 0..seconds {
            series.last += 1;
            let at = jiff::Timestamp::now().as_millisecond();
            let answer = self
                .client
                .post(format!("{}/api/v1/import/prometheus", self.agent))
                .body(format!("scenario_step {} {at}\n", series.last))
                .send()
                .await
                .safe("vmagent did not take a sample.")?;
            check(answer.status().is_success(), "vmagent refused a sample.")?;
            sleep(Duration::from_secs(1)).await;
        }
        Ok(())
    }

    /// Waits until every sample is in the store, each once. vmagent pauses up to a minute between
    /// two tries.
    async fn complete(&self, series: &Series) -> Result<Duration> {
        let started = Instant::now();
        let expected: Vec<u64> = (1..=series.last).collect();
        while started.elapsed() < Duration::from_secs(150) {
            let _ = self
                .client
                .get(format!("{}/internal/force_flush", self.store))
                .send()
                .await;
            if self.stored().await? == expected {
                return Ok(started.elapsed());
            }
            sleep(Duration::from_secs(1)).await;
        }
        Err(Failure::assertion("Metrics were lost or stored twice."))
    }

    async fn stored(&self) -> Result<Vec<u64>> {
        let text = self
            .client
            .get(format!(
                "{}/api/v1/export?match[]=scenario_step",
                self.store
            ))
            .send()
            .await
            .safe("The store did not answer.")?
            .text()
            .await
            .safe("Unreadable samples.")?;
        let mut values = Vec::new();
        for line in text.lines() {
            let line: Value = serde_json::from_str(line).safe("Unreadable samples.")?;
            values.extend(
                line.get("values")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_u64),
            );
        }
        values.sort_unstable();
        Ok(values)
    }

    fn seen(&self) -> Result<Seen> {
        self.seen
            .lock()
            .map(|seen| seen.clone())
            .map_err(|_| Failure::harness("The service behind the gateway stopped."))
    }

    /// How many of vmagent's writes the gateway refused because of the token.
    async fn refused(&self) -> Result<u64> {
        let text = self
            .client
            .get(format!("{}/metrics", self.agent))
            .send()
            .await
            .safe("vmagent did not answer.")?
            .text()
            .await
            .safe("Unreadable metrics of vmagent.")?;
        Ok(text
            .lines()
            .filter(|line| {
                line.starts_with("vmagent_remotewrite_requests_total")
                    && (line.contains("status_code=\"401\"")
                        || line.contains("status_code=\"403\""))
            })
            .filter_map(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
            .sum())
    }
}

fn address(port: u16) -> String {
    format!("http://127.0.0.1:{port}")
}

/// Reserves a port for a container until the value is dropped.
fn port() -> Result<Held> {
    Held::reserve().safe("Cannot reserve a port for a container.")
}

/// Starts one container on the network of the host, because Permesi listens on loopback only.
async fn run(
    engine: &mut Podman,
    suffix: &str,
    options: &[String],
    image: &str,
    arguments: &[String],
) -> Result<()> {
    let name = format!("ps-{}-{suffix}", engine.run_id);
    engine.names.push(name.clone());
    let label = format!("io.permesi.scenario={}", engine.run_id);
    let mut command = engine.command();
    command
        .args(["run", "--detach", "--log-driver=none", "--network", "host"])
        .args(["--name", &name, "--label", &label])
        .args(options)
        .arg(image)
        .args(arguments);
    output(&mut command, 180).await?;
    Ok(())
}

/// Everything that must not write: no token, the token of another application, an ID token, the
/// token of a person who may write, and a machine without the scope. A forged identity never arrives.
async fn refusals(
    context: &mut Context<'_>,
    fixture: &Fixture,
    stack: &Stack,
    app: &Application,
    other: &Application,
) -> Result<()> {
    let [write, read] = [0, 1].map(|index| app.scopes.get(index).cloned().unwrap_or_default());
    let request = Request::new(context, fixture)?;
    let code = issue(context, &request).await?;
    let fields = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("client_id", &app.public.client_id.to_string()),
        ("redirect_uri", context.gateway.callback.as_str()),
        ("code_verifier", request.verifier.as_str()),
    ];
    let person: Value = context
        .gateway
        .token_on_replica(0, &fields)
        .await?
        .json()
        .await
        .safe("Invalid token answer.")?;
    let (person, id_token) = (
        text_field(&person, "access_token")?,
        text_field(&person, "id_token")?,
    );
    let owner = context
        .api
        .user_id
        .ok_or_else(|| Failure::harness("Missing person."))?
        .to_string();
    let machine = Machine::create(context.manager, app, 0).await?;
    let reader = Machine::create(context.manager, app, 1).await?;
    let foreign = Machine::create(context.manager, other, 0).await?;
    let token = machine.token(context.api, &write).await?;
    let without_scope = reader.token(context.api, &read).await?;
    let foreign = foreign.token(context.api, &write).await?;
    let mut changed = token.clone();
    changed.push('A');
    let refused = |status| (status, String::new());
    for (what, path, token, expected) in [
        ("no token", "/write", None, refused(401)),
        ("other application", "/write", Some(&foreign), refused(403)),
        ("ID token", "/write", Some(&id_token), refused(403)),
        ("person", "/write", Some(&person), refused(403)),
        ("other scope", "/write", Some(&without_scope), refused(403)),
        ("changed token", "/write", Some(&changed), refused(401)),
        ("machine", "/write", Some(&token), (200, machine.subject())),
        ("person reads", "/read", Some(&person), (200, owner)),
        ("nobody reads", "/read", None, refused(401)),
        // Nothing is checked there, so nobody may be named.
        ("unchecked", "/open", None, (200, String::new())),
        ("unchecked", "/open", Some(&token), (200, String::new())),
    ] {
        let answer = stack.probe(path, token.map(String::as_str)).await?;
        if answer != expected {
            println!("{what} at {path}: {} instead of {}", answer.0, expected.0);
        }
        check(
            answer == expected,
            "The gateway decided otherwise, see the line above, or handed on another identity.",
        )?;
    }
    let in_address = format!("/write?access_token={token}");
    check(
        stack.probe(&in_address, None).await?.0 == 401,
        "The gateway took a token from the address.",
    )
}

/// A new signing key while metrics are written: Envoy knows it before the first token uses it.
async fn key_change(context: &Context<'_>, stack: &Stack, series: &mut Series) -> Result<()> {
    let (before, refused) = (stack.seen()?.keys, stack.refused().await?);
    context.infrastructure.rotate_oidc_key().await?;
    let started = Instant::now();
    while stack.seen()?.keys.len() == before.len() {
        check(
            started.elapsed() < Duration::from_secs(180),
            "No token used the new signing key.",
        )?;
        stack.write(series, 1).await?;
    }
    let first = started.elapsed();
    stack.write(series, 15).await?;
    stack.complete(series).await?;
    let refused = stack.refused().await? - refused;
    println!(
        "key change: first write with the new key after {} s, {refused} writes refused",
        first.as_secs()
    );
    check(
        first.as_secs().cast_signed() >= context.policy.signing_key_delay && refused == 0,
        "The gateway met a signing key that it did not know.",
    )
}

/// A new secret goes into the file, by hand or through OpenBao, and vmagent uses it without a
/// restart. Then the old one ends.
async fn new_secret(
    context: &Context<'_>,
    stack: &Stack,
    series: &mut Series,
    app: &Application,
    agent: Machine,
    through_openbao: bool,
) -> Result<Machine> {
    let path = format!("{}/machines/{}/secrets", app.path, agent.id);
    let issued: Value = context
        .manager
        .json(
            Method::POST,
            &path,
            Some(json!({"expected_current": agent.secret_id})),
            StatusCode::CREATED,
        )
        .await?;
    let (secret_id, secret) = credential_fields(&issued)?;
    let refused = stack.refused().await?;
    if through_openbao {
        openbao::put(context.infrastructure, &secret).await?;
    } else {
        std::fs::write(&stack.secret, &secret).safe("Cannot change the secret file.")?;
    }
    let started = Instant::now();
    loop {
        let used: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM application_machine_tokens WHERE secret_id = $1)",
        )
        .bind(secret_id)
        .fetch_one(context.pool)
        .await
        .safe("Cannot read the receipts of machines.")?;
        if used {
            break;
        }
        check(
            started.elapsed() < Duration::from_secs(120),
            "vmagent did not use its new secret.",
        )?;
        stack.write(series, 1).await?;
    }
    let took = started.elapsed();
    context
        .manager
        .status(
            Method::DELETE,
            &format!("{path}/{}", agent.secret_id),
            None,
            StatusCode::NO_CONTENT,
        )
        .await?;
    stack.write(series, 70).await?;
    stack.complete(series).await?;
    let refused = stack.refused().await? - refused;
    println!(
        "new secret {}: used after {} s without a restart, {refused} writes refused",
        if through_openbao {
            "in OpenBao"
        } else {
            "in the file"
        },
        took.as_secs()
    );
    check(refused == 0, "Writes were refused around a new secret.")?;
    Ok(Machine {
        secret_id,
        secret,
        ..agent
    })
}

/// Permesi is away longer than a token lives. vmagent keeps the metrics and sends them later.
async fn outage(context: &mut Context<'_>, stack: &Stack, series: &mut Series) -> Result<()> {
    let replicas = context.services.replica_count();
    for index in 0..replicas {
        context
            .services
            .stop_replica(index, StopMode::Abrupt)
            .await?;
    }
    stack.write(series, context.outage_seconds).await?;
    let missing = series.last - u64::try_from(stack.stored().await?.len()).unwrap_or_default();
    check(
        missing > 0,
        "Metrics arrived although no token could be renewed.",
    )?;
    context.services.restore_stopped().await?;
    let took = stack.complete(series).await?;
    println!(
        "outage of {} s: {missing} samples waited, all there {} s after Permesi came back",
        context.outage_seconds,
        took.as_secs()
    );
    Ok(())
}

/// A stopped machine gets no token at once. The gateway accepts its last one until that ends.
async fn stop(
    context: &Context<'_>,
    stack: &Stack,
    app: &Application,
    agent: Machine,
) -> Result<()> {
    let scope = app.scopes.first().cloned().unwrap_or_default();
    let token = agent.token(context.api, &scope).await?;
    let ends = part(&token, 1)
        .and_then(|claims| claims.get("exp")?.as_i64())
        .ok_or_else(|| Failure::assertion("A token has no end."))?;
    let _: Value = context
        .manager
        .json(
            Method::PATCH,
            &format!("{}/machines/{}", app.path, agent.id),
            Some(json!({"disabled": true})),
            StatusCode::OK,
        )
        .await?;
    let stopped = Instant::now();
    check(
        agent.ask(context.api, &scope).await?.status() == StatusCode::UNAUTHORIZED,
        "A stopped machine got a token.",
    )?;
    let mut last = 200;
    while last == 200 && stopped.elapsed() < Duration::from_secs(200) {
        sleep(Duration::from_millis(500)).await;
        last = stack.probe("/write", Some(&token)).await?.0;
    }
    let late = jiff::Timestamp::now().as_second() - ends;
    println!(
        "stop: no new token at once; the gateway refused the last one after {} s, {late} s after its end",
        stopped.elapsed().as_secs()
    );
    check(
        last == 401 && (0..=ENVOY_TOLERANCE + 2).contains(&late),
        "The gateway accepted the token of a stopped machine for too long.",
    )
}
