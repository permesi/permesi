//! Run ownership and unconditional cleanup, including cancellation and partial startup.

use crate::{
    browser::Browser,
    cases,
    cli::Options,
    client::{Actor, Api, Fixture},
    error::{Failure, Result, Safe},
    files::PrivateDir,
    gateway::Gateway,
    infrastructure::Infrastructure,
    interop::Transport,
    journal::Journal,
    manifest::Manifest,
    podman::Podman,
    registry::Case,
    report::Report,
    resource::ResourceServer,
    services::{Policy, Services},
    tls::Tls,
    topology::Topology,
};
use std::{path::Path, time::Instant};

/// Validated immutable inputs, separate from mutable resources that must survive cancellation.
pub struct Inputs<'a> {
    pub options: &'a Options,
    pub selected: &'a [Case],
    pub manifest: &'a Manifest,
    pub binaries: [&'a Path; 2],
    pub web: &'a Path,
}

/// Shared run state produced by owned stack startup for the per-case loop.
struct Owned {
    tls: Tls,
    policy: Policy,
    owner: Actor,
    api: Api,
    outsider: Api,
}

/// Every resource handle remains here when the scenario future is cancelled.
pub struct Runtime {
    private: PrivateDir,
    engine: Podman,
    services: Services,
    gateway: Option<Gateway>,
    browser: Option<Browser>,
    infra: Option<Infrastructure>,
    resource: Option<ResourceServer>,
    better_auth: Option<crate::better_auth::BetterAuth>,
}

impl Runtime {
    /// Performs read-only engine preflight; no container or network exists until execute begins.
    pub async fn new(id: String) -> Result<Self> {
        let private = PrivateDir::new()?;
        let engine = Podman::new(id).await?;
        private.write("owner", engine.run_id.as_bytes())?;
        Ok(Self {
            private,
            engine,
            services: Services::default(),
            gateway: None,
            browser: None,
            infra: None,
            resource: None,
            better_auth: None,
        })
    }

    /// Writes a non-secret ownership record before startup so interrupted runs can be recovered manually.
    pub fn ownership(&mut self, directory: &Path, repetition: u32) -> Result<()> {
        self.services.journal(Journal::new(
            directory,
            repetition,
            &self.engine.run_id,
            &self.engine.network,
            &self.private.0,
        ))
    }

    /// Starts the stack in recorded ownership order; partial startup always stays available for cleanup.
    pub async fn execute(
        &mut self,
        inputs: &Inputs<'_>,
        repetition: u32,
        report: &mut Report,
    ) -> Result<()> {
        let options = inputs.options;
        let owned = self.start_owned_stack(inputs, report).await?;
        let gateway = self
            .gateway
            .as_ref()
            .ok_or_else(|| Failure::harness("Issuer state missing."))?;
        let infra = self
            .infra
            .as_ref()
            .ok_or_else(|| Failure::harness("Infrastructure state missing."))?;
        let browser = self
            .browser
            .as_mut()
            .ok_or_else(|| Failure::harness("Browser state missing."))?;
        for case in inputs.selected {
            gateway.replica_a();
            let started = Instant::now();
            let result = async {
                let fixture =
                    Fixture::create(&owned.api, inputs.manifest, options.seed, &gateway.callback)
                        .await?;
                if crate::better_auth::required(case.id) {
                    start_better_auth(
                        &self.private,
                        &owned.tls,
                        options,
                        &mut self.services,
                        &mut self.better_auth,
                        &owned.api,
                        &fixture,
                    )
                    .await?;
                }
                let mut context = cases::Context {
                    browser,
                    services: &mut self.services,
                    gateway,
                    owner: &owned.owner,
                    api: &owned.api,
                    manager: &owned.api,
                    outsider: &owned.outsider,
                    pool: &infra.pool,
                    admin_dsn: &infra.admin_dsn,
                    policy: &owned.policy.oauth,
                    credential_grace_seconds: owned.policy.credential_grace_seconds,
                    access_token_ttl_seconds: owned.policy.access_token_ttl_seconds,
                    resource: self
                        .resource
                        .as_ref()
                        .ok_or_else(|| Failure::harness("Resource server state missing."))?,
                    infrastructure: infra,
                    manifest: inputs.manifest,
                    better_auth: self.better_auth.as_ref(),
                    fixture_seed: options.seed,
                    load_seconds: options.load_seconds,
                    outage_seconds: options.outage_seconds,
                    engine: &mut self.engine,
                    private: &self.private,
                };
                cases::execute(case.id, &mut context, &fixture).await
            }
            .await;
            if let Err(error) = settle_case(&mut self.services, &mut self.better_auth).await {
                report.record(*case, repetition, started, result.and(Err(error.clone())));
                return Err(error);
            }
            report.record(*case, repetition, started, result);
        }
        Ok(())
    }

    /// Starts owned infrastructure, gateway, services, resource and browser, then
    /// registers and authenticates the shared real fixture accounts.
    async fn start_owned_stack(
        &mut self,
        inputs: &Inputs<'_>,
        report: &mut Report,
    ) -> Result<Owned> {
        let options = inputs.options;
        let (tls, policy) = self
            .start_services(options, inputs.binaries, Some(inputs.web))
            .await?;
        let gateway = self
            .gateway
            .as_ref()
            .ok_or_else(|| Failure::harness("Issuer state missing."))?;
        let infra = self
            .infra
            .as_ref()
            .ok_or_else(|| Failure::harness("Infrastructure state missing."))?;
        report.record_rate_budgets(&policy);
        self.resource = Some(start_resource(&tls, gateway, options.request_seconds).await?);
        self.services.resource_origin(
            &self
                .resource
                .as_ref()
                .ok_or_else(|| Failure::harness("Resource server state missing."))?
                .origin,
        )?;
        start_browser(
            &mut self.engine,
            &mut self.browser,
            &mut self.services,
            &tls,
            options,
            report,
        )
        .await?;
        let browser = self
            .browser
            .as_mut()
            .ok_or_else(|| Failure::harness("Browser state missing."))?;
        let anonymous =
            Api::anonymous(gateway.origin.clone(), tls.client(options.request_seconds)?);
        println!("Registering and authenticating real fixture accounts.");
        let (owner, api, outsider) =
            fixture_actors(browser, &anonymous, infra, &gateway.callback).await?;
        Ok(Owned {
            tls,
            policy,
            owner,
            api,
            outsider,
        })
    }

    /// Starts the owned backend stack; a browser-free fixture has no web assets.
    async fn start_services(
        &mut self,
        options: &Options,
        binaries: [&Path; 2],
        web: Option<&Path>,
    ) -> Result<(Tls, Policy)> {
        self.engine.create_network().await?;
        println!("Starting disposable PostgreSQL, OpenBao and Mailpit.");
        self.infra = Some(
            Infrastructure::start(&mut self.engine, &self.private, options.readiness_seconds)
                .await?,
        );
        let infra = self
            .infra
            .as_ref()
            .ok_or_else(|| Failure::harness("Infrastructure state missing."))?;
        let tls = Tls::new(&self.private)?;
        let topology = if options.mailpit.reset {
            Topology::mailpit_reset(&self.private.0)?
        } else {
            Topology::new(&self.private.0, options.replicas)?
        };
        self.gateway = Some(Gateway::start(&tls, web, &topology, options.request_seconds).await?);
        let gateway = self
            .gateway
            .as_ref()
            .ok_or_else(|| Failure::harness("Issuer state missing."))?;
        println!(
            "Starting real Genesis and {} Permesi replicas.",
            topology.replicas.len()
        );
        let policy = self
            .services
            .start(binaries, &topology, infra, &gateway.origin, options)?;
        self.services.ready().await?;
        Ok((tls, policy))
    }

    /// Runs one counted email contract against the owned API and capture, never a browser.
    pub async fn mailpit_auth(&mut self, options: &Options, binaries: [&Path; 2]) -> Result<()> {
        self.engine.teardown = Some(crate::podman::teardown::Teardown::default());
        self.engine.ignore_image_volumes = true;
        let (tls, _) = self.start_services(options, binaries, None).await?;
        let gateway = self
            .gateway
            .as_ref()
            .ok_or_else(|| Failure::harness("Issuer state missing."))?;
        let infra = self
            .infra
            .as_ref()
            .ok_or_else(|| Failure::harness("Infrastructure state missing."))?;
        let api = Api::anonymous(gateway.origin.clone(), tls.client(options.request_seconds)?);
        if options.mailpit.reset {
            crate::mailpit_reset::assert_reset(&api, infra).await
        } else if options.mailpit.resend {
            crate::mailpit_resend::assert_resend(&api, gateway, infra).await
        } else {
            crate::mailpit_signup::assert_signup(&api, infra).await
        }
    }

    /// Wraps the unchanged cleanup with Mailpit-only evidence; receipt failures do not mask case failures.
    pub async fn mailpit_cleanup(&mut self, options: &Options) -> Vec<Failure> {
        let mut audit = self.engine.teardown.take().unwrap_or_default();
        audit.capture(&self.engine).await;
        let errors = self.cleanup(options.cleanup_seconds).await;
        audit.finish(&self.engine, errors.is_empty()).await;
        if audit.write(&options.report_dir).is_err() {
            eprintln!("Cannot publish Mailpit teardown receipt.");
        }
        errors
    }

    /// Attempts every resource cleanup independently; failed process stops do not prevent container removal.
    pub async fn cleanup(&mut self, seconds: u64) -> Vec<Failure> {
        let mut errors = Vec::new();
        if let Some(mut app) = self.better_auth.take() {
            let result = tokio::time::timeout(std::time::Duration::from_secs(5), app.stop())
                .await
                .safe("Better Auth fixture shutdown exceeded its deadline.")
                .and_then(std::convert::identity);
            if let Err(error) = result {
                errors.push(error);
            } else if let Err(error) = self.services.better_auth_identity(None) {
                errors.push(error);
            }
        }
        if let Some(browser) = &mut self.browser {
            let result = tokio::time::timeout(std::time::Duration::from_secs(5), browser.stop())
                .await
                .safe("Browser shutdown exceeded its deadline.")
                .and_then(std::convert::identity);
            if let Err(error) = result {
                errors.push(error);
            } else if let Err(error) = self.services.browser_identity(None) {
                errors.push(error);
            }
        }
        errors.extend(self.services.stop().await);
        if let Some(resource) = &mut self.resource {
            let result = tokio::time::timeout(std::time::Duration::from_secs(5), resource.stop())
                .await
                .safe("Resource shutdown exceeded its deadline.")
                .and_then(std::convert::identity);
            if let Err(error) = result {
                errors.push(error);
            }
        }
        if let Some(gateway) = &mut self.gateway {
            let result = tokio::time::timeout(std::time::Duration::from_secs(5), gateway.stop())
                .await
                .safe("Gateway shutdown exceeded its deadline.")
                .and_then(std::convert::identity);
            if let Err(error) = result {
                errors.push(error);
            }
        }
        if let Some(infra) = &self.infra
            && tokio::time::timeout(std::time::Duration::from_secs(5), infra.pool.close())
                .await
                .is_err()
        {
            errors.push(Failure::harness(
                "Database pool shutdown exceeded its deadline.",
            ));
        }
        // Each owned removal has its own deadline; one timeout must not cancel the remaining cleanup.
        errors.extend(self.engine.cleanup_bounded(seconds).await);
        if let Err(error) = self.private.remove() {
            errors.push(error);
        }
        for error in &mut errors {
            error.kind = crate::error::Kind::Cleanup;
        }
        errors
    }
}

/// Creates both real accounts and browser sessions through the product. Only the first operator
/// is seeded, because the claim with a Vault token is not what these cases are about.
async fn fixture_actors(
    browser: &mut Browser,
    anonymous: &Api,
    infra: &crate::infrastructure::Infrastructure,
    callback: &str,
) -> Result<(Actor, Api, Api)> {
    let mail = &infra.mail;
    let owner = Actor::signup(anonymous, mail).await?;
    let api = owner.login(browser, anonymous, callback, "owner").await?;
    sqlx::query("INSERT INTO platform_operators(user_id,note) VALUES($1,'scenario fixture')")
        .bind(api.user_id)
        .execute(&infra.pool)
        .await
        .safe("Cannot designate the fixture operator.")?;
    let outsider = Actor::signup(anonymous, mail).await?;
    let outsider = outsider
        .login(browser, anonymous, callback, "outsider")
        .await?;
    Ok((owner, api, outsider))
}

/// Starts the owned TLS resource with the gateway's issuer and normal verification.
async fn start_resource(tls: &Tls, gateway: &Gateway, seconds: u64) -> Result<ResourceServer> {
    ResourceServer::start(
        tls,
        Transport {
            client: tls.client(seconds)?,
            issuer: gateway.origin.clone(),
        },
    )
    .await
}

/// Builds/verifies the private browser worker and retains its handle across cancellation.
async fn start_browser(
    engine: &mut Podman,
    browser: &mut Option<Browser>,
    services: &mut Services,
    tls: &Tls,
    options: &Options,
    report: &mut Report,
) -> Result<()> {
    let files = PrivateDir::new()?;
    files.write("Containerfile", include_bytes!("../browser/Containerfile"))?;
    files.write("browser.mjs", include_bytes!("../browser/browser.mjs"))?;
    files.write("entrypoint.sh", include_bytes!("../browser/entrypoint.sh"))?;
    println!("Starting isolated Chromium with the run CA.");
    let image = engine
        .browser_image(&options.browser_image, &files.0)
        .await?;
    report.components.browser_image = engine.image_identity(&image).await?;
    report.components.postgres_image = engine
        .image_identity(crate::infrastructure::POSTGRES_IMAGE)
        .await?;
    report.components.openbao_image = engine
        .image_identity(crate::infrastructure::OPENBAO_IMAGE)
        .await?;
    *browser = Some(Browser::spawn(
        engine,
        &image,
        &tls.ca,
        options.browser_seconds,
    )?);
    let browser = browser
        .as_mut()
        .ok_or_else(|| Failure::harness("Missing browser ownership."))?;
    services.browser_identity(browser.identity()?)?;
    browser.ready().await?;
    engine.verify_private_logs().await
}

/// Registers a fresh confidential client and starts the owned Better Auth fixture for one case.
async fn start_better_auth(
    private: &PrivateDir,
    tls: &Tls,
    options: &Options,
    services: &mut Services,
    slot: &mut Option<crate::better_auth::BetterAuth>,
    api: &Api,
    fixture: &Fixture,
) -> Result<()> {
    let config = crate::better_auth::configure(api, fixture).await?;
    let app = crate::better_auth::BetterAuth::spawn(
        private,
        tls,
        options.better_auth_fixture.as_deref(),
        options.request_seconds,
        options.readiness_seconds,
        &config,
    )?;
    services.better_auth_identity(app.identity()?)?;
    *slot = Some(app);
    let app = slot
        .as_mut()
        .ok_or_else(|| Failure::harness("Missing Better Auth fixture."))?;
    app.ready().await?;
    crate::better_auth::register_callback(api, fixture, app).await?;
    // Revalidate the issuer's cached key set once before the library fetches it: the
    // JWKS endpoint serves a bounded cache and a preceding key-rotation case can leave
    // it holding retired key versions. The issuer's documented refresh contract is
    // `Cache-Control: no-cache` — the same directive the openidconnect fixture uses for
    // its unknown-kid refresh — so the library's plain key fetch starts from current
    // versions instead of a stale replica cache.
    let primed = api
        .client
        .get(format!("{}/.well-known/jwks.json", api.origin))
        .header(reqwest::header::CACHE_CONTROL, "no-cache")
        .send()
        .await
        .safe("Better Auth JWKS revalidation request failed.")?;
    crate::error::check(
        primed.status() == reqwest::StatusCode::OK,
        "Better Auth JWKS revalidation was rejected.",
    )?;
    Ok(())
}

/// Stops the per-case fixture and restores stopped replica slots; the first failure wins.
async fn settle_case(
    services: &mut Services,
    slot: &mut Option<crate::better_auth::BetterAuth>,
) -> Result<()> {
    let stopped = if let Some(mut app) = slot.take() {
        app.stop()
            .await
            .and_then(|()| services.better_auth_identity(None))
    } else {
        Ok(())
    };
    let restored = services.restore_stopped().await;
    stopped.and(restored)
}

/// Runs one independent stack under the whole-run deadline, then cleans up outside that cancelled future.
pub async fn repetition(
    inputs: &Inputs<'_>,
    number: u32,
    directory: &Path,
    deadline: tokio::time::Instant,
    report: &mut Report,
) -> Result<()> {
    let mut runtime = Runtime::new(format!("{}-{number}", report.run_id)).await?;
    runtime.ownership(directory, number)?;
    let result = tokio::select! {
        result=tokio::time::timeout_at(deadline,runtime.execute(inputs,number,report))=>result.safe("Scenario run exceeded its total deadline.").and_then(std::convert::identity),
        ()=interrupted()=>Err(Failure::harness("Scenario run interrupted; owned resources are being removed.")),
    };
    println!("Cleaning up owned processes and containers.");
    report
        .cleanup_failures
        .extend(runtime.cleanup(inputs.options.cleanup_seconds).await);
    result
}

/// SIGINT/SIGTERM cancel scenario work while preserving the separate cleanup phase.
pub(crate) async fn interrupted() {
    let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    else {
        std::future::pending::<()>().await;
        return;
    };
    tokio::select! { _=tokio::signal::ctrl_c()=>{}, _=term.recv()=>{} }
}
