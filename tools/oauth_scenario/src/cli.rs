//! Runner-only CLI policy, separate from product configuration and deployment credentials.

use crate::registry::Suite;
use clap::{Args, Parser};
use std::path::PathBuf;

/// Mutually exclusive, browser-free fixture selectors.
#[derive(Args, Clone)]
#[group(multiple = false)]
pub struct Mailpit {
    /// Runs the real private SMTP signup contract without a browser or web build.
    #[arg(long = "mailpit-signup", conflicts_with_all = ["list", "cases"])]
    pub signup: bool,
    /// Runs the real private SMTP resend contract without a browser or web build.
    #[arg(long = "mailpit-resend", conflicts_with_all = ["list", "cases"])]
    pub resend: bool,
    /// Runs the real private SMTP password reset contract without a browser or web build.
    #[arg(long = "mailpit-reset", conflicts_with_all = ["list", "cases"])]
    pub reset: bool,
}

/// Protocol oracle for the fresh-package gate: real OPAQUE signup against packaged services.
///
/// The origins must be loopback HTTPS endpoints of the gate's own containers; the CA is
/// the only trust anchor, and the client is the explicit nonzero one the gate provisioned.
#[derive(Args, Clone)]
pub struct Package {
    /// Runs signup and original-link redemption, driven by commands on standard input.
    #[arg(long = "package-signup", requires_all = ["api_origin", "genesis_origin", "link_origin", "client_id", "ca"], conflicts_with_all = ["list", "cases", "signup", "resend", "reset"])]
    pub gate: bool,
    /// Check two disposable instances using the same native protocol client.
    #[arg(long = "package-second-instance", requires = "gate")]
    pub second_instance: bool,
    #[arg(long = "package-api-origin")]
    pub api_origin: Option<String>,
    #[arg(long = "package-genesis-origin")]
    pub genesis_origin: Option<String>,
    /// Origin the mailed verification link must carry.
    #[arg(long = "package-link-origin")]
    pub link_origin: Option<String>,
    #[arg(long = "package-client-id")]
    pub client_id: Option<uuid::Uuid>,
    #[arg(long = "package-ca")]
    pub ca: Option<PathBuf>,
}

/// Bounded runner options; no live database, service URL or user credential input is accepted.
#[derive(Parser, Clone)]
#[command(
    version,
    about = "Run real OAuth scenarios on a disposable local Podman stack"
)]
pub struct Options {
    #[arg(long)]
    pub list: bool,
    #[command(flatten)]
    pub mailpit: Mailpit,
    #[command(flatten)]
    pub package: Package,
    #[arg(long, value_enum, default_value = "full")]
    pub suite: Suite,
    #[arg(long = "case")]
    pub cases: Vec<String>,
    #[arg(long)]
    pub scenario: Option<PathBuf>,
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=100))]
    pub repeat: u32,
    /// Starts only owned local processes; limits bound the runner's resource usage.
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u16).range(3..=5))]
    pub replicas: u16,
    #[arg(long, default_value_t = 1)]
    pub seed: u64,
    /// Requires runner and both service binaries to identify the same full commit before startup.
    #[arg(long, env = "PERMESI_SCENARIO_EXPECTED_COMMIT", value_parser = crate::identity::parse_commit)]
    pub expected_commit: Option<String>,
    #[arg(long)]
    pub permesi_bin: Option<PathBuf>,
    #[arg(long)]
    pub genesis_bin: Option<PathBuf>,
    #[arg(long)]
    pub web_dist: Option<PathBuf>,
    /// Node fixture package for the Better Auth interoperability cases.
    #[arg(long)]
    pub better_auth_fixture: Option<PathBuf>,
    #[arg(long, default_value = ".tmp/oauth-scenarios")]
    pub report_dir: PathBuf,
    #[arg(long, default_value_t = 900, value_parser = clap::value_parser!(u64).range(30..=3600))]
    pub timeout_seconds: u64,
    #[arg(long, default_value_t = 90, value_parser = clap::value_parser!(u64).range(1..=300))]
    pub readiness_seconds: u64,
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=60))]
    pub request_seconds: u64,
    #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u64).range(1..=120))]
    pub browser_seconds: u64,
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=120))]
    pub cleanup_seconds: u64,
    /// Overrides the owned issuer through its existing clap/dispatch policy, including real expiry tests.
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(i64).range(1..=3600))]
    pub access_token_ttl_seconds: i64,
    /// How long a new signing key is published before it signs; the JWKS cache time of the fixture
    /// is the least that the product takes.
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(i64).range(2..=86_400))]
    pub signing_key_delay_seconds: i64,
    /// Gives bulk fixture traffic a finite shared budget without changing product defaults.
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(i64).range(1..=100_000))]
    pub auth_rate_limit_ip_attempts: i64,
    /// Keeps repeated fixture logins from exhausting the product's per-account budget.
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(i64).range(1..=100_000))]
    pub auth_rate_limit_account_attempts: i64,
    /// Keeps bulk cross-replica token requests within a finite fixture-only IP budget.
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(i64).range(1..=100_000))]
    pub oauth_token_rate_ip_attempts: i64,
    /// Keeps repeated shared-client race cases within a finite fixture-only budget.
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(i64).range(1..=100_000))]
    pub oauth_token_rate_client_ip_attempts: i64,
    /// How long `load.steady` and `load.machines` run each workload with each number of people.
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u32).range(1..=300))]
    pub load_seconds: u32,
    /// How long `machines.gateway` keeps Permesi away; longer than a machine's token lives.
    #[arg(long, default_value_t = 90, value_parser = clap::value_parser!(u32).range(70..=1200))]
    pub outage_seconds: u32,
    /// Starts the services with this many database connections instead of the product default.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=200))]
    pub db_max_connections: Option<u32>,
    #[arg(long, default_value = "localhost/permesi-scenario-browser:1")]
    pub browser_image: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rejects ambiguous or contradictory fixture selections before any services start.
    #[test]
    fn cli_mailpit_cases_remain_exclusive() -> Result<(), clap::Error> {
        let flags = ["--mailpit-signup", "--mailpit-resend", "--mailpit-reset"];
        for (selected, flag) in flags.into_iter().enumerate() {
            let Mailpit {
                signup,
                resend,
                reset,
            } = Options::try_parse_from(["scenario", flag])?.mailpit;
            assert_eq!(
                [signup, resend, reset],
                std::array::from_fn(|i| i == selected)
            );
            for other in flags
                .into_iter()
                .filter(|other| *other != flag)
                .chain(["--list"])
            {
                assert!(Options::try_parse_from(["scenario", flag, other]).is_err());
            }
            assert!(Options::try_parse_from(["scenario", flag, "--case", "signup"]).is_err());
        }
        Ok(())
    }

    #[test]
    fn cli_package_signup_requires_every_endpoint_input() -> Result<(), clap::Error> {
        let inputs = [
            ("--package-api-origin", "https://localhost:1"),
            ("--package-genesis-origin", "https://localhost:2"),
            ("--package-link-origin", "https://localhost:3"),
            (
                "--package-client-id",
                "7f0b1d52-5d9f-4a6f-a1e1-0f4e2f5ac001",
            ),
            ("--package-ca", "/ca.pem"),
        ];
        let complete = || {
            inputs
                .iter()
                .flat_map(|(flag, value)| [*flag, *value])
                .chain(["--package-signup"])
        };
        let parse = |arguments: Vec<&str>| {
            Options::try_parse_from(["scenario"].into_iter().chain(arguments))
        };
        assert!(parse(complete().collect())?.package.gate);
        for skipped in 0..inputs.len() {
            let partial = inputs
                .iter()
                .enumerate()
                .filter(|(index, _)| *index != skipped)
                .flat_map(|(_, (flag, value))| [*flag, *value])
                .chain(["--package-signup"])
                .collect();
            assert!(parse(partial).is_err());
        }
        for other in ["--list", "--mailpit-signup"] {
            assert!(parse(complete().chain([other]).collect()).is_err());
        }
        Ok(())
    }

    #[test]
    fn cli_bounds_replica_counts_before_startup() -> Result<(), clap::Error> {
        assert_eq!(Options::try_parse_from(["scenario"])?.replicas, 3);
        for count in ["3", "4", "5"] {
            assert_eq!(
                Options::try_parse_from(["scenario", "--replicas", count])?
                    .replicas
                    .to_string(),
                count
            );
        }
        for count in ["0", "1", "2", "6", "65536", "-1", "invalid"] {
            assert!(Options::try_parse_from(["scenario", "--replicas", count]).is_err());
        }
        Ok(())
    }
}
