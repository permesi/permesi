//! Validate the sole SMTP endpoint and resolve opt-in workload credentials before listening.
//! Neither operation contacts the relay.
use crate::api::handlers::auth::registration::Policy;
use crate::cli::globals::GlobalArgs;
use anyhow::{Context, Result, ensure};
use clap::ArgMatches;
use lettre::{
    message::Mailbox,
    transport::smtp::{authentication::Credentials, client::Certificate},
};
use rustls::pki_types::{CertificateDer, pem::PemObject as _};
use std::{fmt, io::ErrorKind, net::IpAddr, sync::Arc, time::Duration};
#[derive(Clone, Copy, Debug)]
pub(super) enum Security {
    Implicit,
    StartTls,
    Local,
}
#[derive(Clone, Copy, Debug)]
enum SmtpCredentialSource {
    None,
    OpenBao,
}

impl SmtpCredentialSource {
    /// Validate dispatch input and forbid credentials on the loopback plaintext transport.
    fn from_matches(m: &ArgMatches, security: Security) -> Result<Self> {
        match m
            .get_one::<String>("smtp-credential-source")
            .map(String::as_str)
        {
            Some("none") => Ok(Self::None),
            Some("openbao") => match security {
                Security::Implicit | Security::StartTls => Ok(Self::OpenBao),
                Security::Local => anyhow::bail!("SMTP credentials require TLS"),
            },
            _ => anyhow::bail!("invalid SMTP credential source"),
        }
    }
}

#[derive(Clone)]
pub(crate) struct SmtpSettings {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) security: Security,
    pub(super) from: Mailbox,
    pub(super) ca: Option<Certificate>,
    pub(super) timeout: Duration,
    pub(super) credentials: Option<Arc<Credentials>>,
}

impl fmt::Debug for SmtpSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpSettings")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("security", &self.security)
            .field("from", &self.from)
            .field("ca", &self.ca)
            .field("timeout", &self.timeout)
            .field("auth_configured", &self.credentials().is_some())
            .finish_non_exhaustive()
    }
}

impl SmtpSettings {
    /// Return startup-cached authentication for use after TLS verification.
    pub(crate) fn credentials(&self) -> Option<&Credentials> {
        self.credentials.as_deref()
    }
}
/// Catalog-only check of the mail tables and column types the runtime statements use, and that
/// the retired `payload_json` column is gone, and that the capacity function this version calls
/// exists and may be called. It reads no row, takes no grant beyond the runtime
/// role's and compares type names, so it does not depend on the session search path.
const MAIL_STORAGE_CONTRACT: &str = "
WITH want(rel, col, typ) AS (VALUES
  ('email_outbox','id','uuid'),('email_outbox','to_email','citext'),('email_outbox','purpose','text'),
  ('email_outbox','user_id','uuid'),('email_outbox','user_revision','uuid'),
  ('email_outbox','verification_id','uuid'),('email_outbox','reset_id','uuid'),
  ('email_outbox','deliver_by','timestamptz'),('email_outbox','message_id','text'),
  ('email_outbox','sealed_payload','bytea'),('email_outbox','key_id','text'),
  ('email_outbox','status','email_outbox_status'),('email_outbox','attempts','int8'),
  ('email_outbox','outcome','text'),('email_outbox','created_at','timestamptz'),
  ('email_outbox','next_attempt_at','timestamptz'),('email_outbox','terminal_at','timestamptz'),
  ('email_outbox','claim_id','uuid'),('email_outbox','claim_expires_at','timestamptz'),
  ('email_outbox_policy','singleton','bool'),('email_outbox_policy','pending_cap','int4'),
  ('email_outbox_policy','retained_cap','int4'),
  ('email_outbox_slot','kind','text'),('email_outbox_slot','slot_no','int4'),
  ('email_outbox_slot','holder','uuid'))
SELECT EXISTS (SELECT FROM pg_constraint WHERE conrelid=to_regclass('public.email_outbox')
                   AND conname='email_outbox_disposition_check' AND contype='c' AND convalidated)
   AND (SELECT count(*) FROM want) = count(*)
   AND NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('public.email_outbox')
                   AND attname = 'payload_json' AND NOT attisdropped)
   AND COALESCE(has_function_privilege(to_regprocedure('public.reserve_email_slots(boolean)'),'EXECUTE'),false)
FROM want
JOIN pg_attribute a ON a.attrelid = to_regclass('public.' || want.rel)
                   AND a.attname = want.col AND NOT a.attisdropped
JOIN pg_type t ON t.oid = a.atttypid AND t.typname = want.typ";

#[derive(Clone, Debug)]
pub struct DeliveryConfig {
    pub(crate) smtp: SmtpSettings,
    credential_source: SmtpCredentialSource,
    pub(super) lease_seconds: i64,
    pub(super) database_timeout_ms: i64,
    policy: Policy,
    pub(crate) pending: i32,
    pub(crate) retained: i32,
}
impl DeliveryConfig {
    /// Resolve the selected source once on startup, without contacting the relay.
    pub(crate) async fn load_smtp_credentials(
        &mut self,
        globals: &GlobalArgs,
        mount: &str,
    ) -> Result<()> {
        self.smtp.credentials = match self.credential_source {
            SmtpCredentialSource::None => None,
            SmtpCredentialSource::OpenBao => Some(Arc::new(
                crate::openbao::kv::read_smtp_credentials(globals, mount).await?,
            )),
        };
        Ok(())
    }

    /// Replicas cannot independently resize the shared pool. The first successful writer fixes the caps.
    /// Before that write, a read-only catalog check refuses storage that is not the canonical layout.
    pub(crate) async fn initialize(&self, pool: &sqlx::PgPool) -> Result<()> {
        super::bounded(self,async {    let mut tx = pool.begin().await?;
    anyhow::ensure!(
        sqlx::query_scalar::<_, bool>(MAIL_STORAGE_CONTRACT).fetch_one(&mut *tx).await?,
        "unsupported email outbox layout: provision a fresh database"
    );
    sqlx::query("INSERT INTO email_outbox_policy(pending_cap,retained_cap) VALUES($1,$2) ON CONFLICT DO NOTHING").bind(self.pending).bind(self.retained).execute(&mut *tx).await?;
    let caps: (i32, i32) =
        sqlx::query_as("SELECT pending_cap,retained_cap FROM email_outbox_policy WHERE singleton")
            .fetch_one(&mut *tx)
            .await?;
    anyhow::ensure!(
        caps == (
            self.pending,
            self.retained
        ),
        "outbox capacity differs from configured policy"
    );
    tx.commit().await?; Ok(())}).await
    }
    /// Share the writer key and authenticated sender domain between the worker and signup transaction.
    pub(crate) fn writer(
        &self,
        keys: std::sync::Arc<super::payload::KeyRing>,
    ) -> super::producer::MailWriter {
        super::producer::MailWriter {
            keys,
            domain: self.smtp.from.email.domain().to_owned(),
        }
    }
    /// Whether mail may still go to this recipient. Confirmation mail also needs registration to
    /// be open for the address now, not only when it was queued; a password reset does not.
    pub(super) fn permits_recipient(
        &self,
        purpose: super::payload::Purpose,
        address: &str,
    ) -> bool {
        match purpose {
            super::payload::Purpose::Verification => self.policy.permits(address),
            super::payload::Purpose::PasswordReset | super::payload::Purpose::SecurityNotice => {
                self.policy.delivery_domain(address).is_some()
            }
        }
    }
    /// Require an explicit transport and bounded deadlines. Only literal loopback in a
    /// restricted sandbox can use plaintext; chain and hostname checks cannot be disabled.
    pub(crate) fn from_matches(m: &ArgMatches) -> Result<Self> {
        let val = |n| m.get_one::<String>(n).map(String::as_str);
        let timeout = *m
            .get_one::<u64>("smtp-timeout-seconds")
            .context("missing SMTP deadline")?;
        let lease_seconds = *m
            .get_one::<i64>("email-lease-seconds")
            .context("missing email lease")?;
        let database_timeout_ms = *m
            .get_one::<i64>("auth-registration-timeout-ms")
            .context("missing database deadline")?;
        ensure!(
            (1..=300).contains(&timeout)
                && (5..=600).contains(&lease_seconds)
                && (1..=10000).contains(&database_timeout_ms)
                && lease_seconds * 1000
                    > i64::try_from(timeout)? * 1000 + database_timeout_ms * 2 + 1000,
            "invalid email operation deadlines"
        );
        let pending = *m
            .get_one::<i32>("email-outbox-pending-cap")
            .context("missing pending cap")?;
        let retained = *m
            .get_one::<i32>("email-outbox-retained-cap")
            .context("missing retained cap")?;
        ensure!(
            2 <= pending && pending <= retained && retained <= 20000,
            "invalid outbox capacity"
        );
        let host = val("smtp-host").context("SMTP host required")?;
        let ip = host.parse::<IpAddr>().ok();
        ensure!(
            ip.is_some()
                || (host.len() <= 253
                    && host.split('.').all(|l| !l.is_empty()
                        && l.len() <= 63
                        && !l.starts_with('-')
                        && !l.ends_with('-')
                        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))),
            "invalid SMTP host"
        );
        let port = *m
            .get_one::<u16>("smtp-port")
            .context("SMTP port required")?;
        let from = val("smtp-from")
            .context("SMTP sender required")?
            .parse::<Mailbox>()
            .map_err(|_| anyhow::anyhow!("invalid SMTP sender"))?;
        crate::api::handlers::auth::registration::parse_domain(from.email.domain())
            .map_err(|_| anyhow::anyhow!("invalid SMTP sender domain"))?;
        let policy = Policy::from_matches(m)?;
        let ca = val("smtp-ca-pem-file")
            .map(|p| -> Result<Certificate> {
                // The file can still arrive or be completed, so each failure is an I/O error.
                let invalid = || std::io::Error::new(ErrorKind::InvalidData, "invalid SMTP CA");
                let bytes = std::fs::read(p).context("cannot read SMTP CA")?;
                // Lettre accepts a PEM stream containing zero certificate blocks.
                CertificateDer::from_pem_slice(&bytes).map_err(|_| invalid())?;
                Ok(Certificate::from_pem(&bytes).map_err(|_| invalid())?)
            })
            .transpose()
            .context("--smtp-ca-pem-file")?;
        let plaintext = *m
            .get_one::<bool>("smtp-allow-local-plaintext")
            .context("missing plaintext policy")?;
        let security = match val("smtp-tls") {
            Some("implicit") => Security::Implicit,
            Some("starttls") => Security::StartTls,
            Some("none")
                if plaintext
                    && policy.sandbox()
                    && ip.is_some_and(|i| i.is_loopback())
                    && ca.is_none() =>
            {
                Security::Local
            }
            _ => anyhow::bail!("invalid SMTP TLS policy"),
        };
        Ok(Self {
            smtp: SmtpSettings {
                host: host.to_owned(),
                port,
                security,
                from,
                ca,
                timeout: Duration::from_secs(timeout),
                credentials: None,
            },
            credential_source: SmtpCredentialSource::from_matches(m, security)?,
            lease_seconds,
            database_timeout_ms,
            policy,
            pending,
            retained,
        })
    }
}
