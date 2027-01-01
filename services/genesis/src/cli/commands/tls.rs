use clap::{Arg, ArgMatches, Command};

const ARG_TLS_PEM_BUNDLE: &str = "tls-pem-bundle";

/// Refuses a blank path, as an environment variable without a value gives one.
fn bundle_path(value: &str) -> Result<String, &'static str> {
    if value.trim().is_empty() {
        return Err("expected the path of the TLS bundle");
    }
    Ok(value.to_owned())
}

/// Reads the bundle of a TCP listener; only a Unix socket does without one.
///
/// # Errors
/// Returns an error naming the setting if the path is missing or blank.
pub fn parse(matches: &ArgMatches) -> anyhow::Result<Option<String>> {
    if matches.contains_id("socket-path") {
        return Ok(None);
    }
    matches
        .get_one::<String>(ARG_TLS_PEM_BUNDLE)
        .filter(|path| !path.trim().is_empty())
        .cloned()
        .map(Some)
        .ok_or_else(|| anyhow::anyhow!("missing required argument: --{ARG_TLS_PEM_BUNDLE}"))
}

pub fn with_args(command: Command) -> Command {
    command.arg(
        Arg::new(ARG_TLS_PEM_BUNDLE)
            .long(ARG_TLS_PEM_BUNDLE)
            .help("Path to TLS bundle (Key + Cert + CA) (PEM)")
            .env("GENESIS_TLS_PEM_BUNDLE")
            .value_parser(bundle_path)
            .required_unless_present("socket-path"),
    )
}
