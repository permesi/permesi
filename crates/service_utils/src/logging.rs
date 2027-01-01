//! Console log format shared by the services.
//!
//! `pretty` is for a person at a terminal: one event spans several coloured lines. A log
//! collector reads line by line, so it would split that event and lose the link between a
//! message and its `request_id`. `json` writes each event as one object on one line, with
//! the fields of the spans around it and no colour codes.
//!
//! Flow Overview: the CLI validates the format, the service installs [`fmt_layer`] behind
//! its own filters, and the binary passes a failed run to [`exit_code`]. The format changes
//! how an event is written, never which events or fields are logged.

use crate::openbao::renew::ShutdownSignal;
use std::{
    io::{self, Write as _},
    process::ExitCode,
    str::FromStr,
    sync::OnceLock,
};
use tracing::Subscriber;
use tracing_subscriber::{
    Layer,
    fmt::{
        self, MakeWriter,
        format::Writer,
        time::{FormatTime, SystemTime},
    },
    registry::LookupSpan,
};

/// Format installed by the running service, read again when it exits with an error.
static INSTALLED: OnceLock<LogFormat> = OnceLock::new();

/// How console log events are written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogFormat {
    /// Several coloured lines per event.
    #[default]
    Pretty,
    /// One JSON object per line.
    Json,
}

impl LogFormat {
    /// Accepted setting values, for the CLI.
    pub const VALUES: [&'static str; 2] = ["pretty", "json"];
}

impl FromStr for LogFormat {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "pretty" => Ok(Self::Pretty),
            "json" => Ok(Self::Json),
            _ => anyhow::bail!("log format must be pretty or json"),
        }
    }
}

/// Build the console layer that writes events to `writer` in `format`.
pub fn fmt_layer<S, W>(format: LogFormat, writer: W) -> Box<dyn Layer<S> + Send + Sync>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let layer = fmt::layer()
        .with_file(false)
        .with_line_number(false)
        .with_thread_ids(false)
        .with_thread_names(false)
        .with_target(false)
        .with_writer(writer);
    match format {
        LogFormat::Pretty => layer.pretty().boxed(),
        // Event fields stay under `fields`, so none can collide with `timestamp` or `level`.
        // `spans` already ends with the current span, so it is not repeated on its own.
        LogFormat::Json => layer.json().with_current_span(false).boxed(),
    }
}

/// Build the console layer for standard output and remember `format` for [`exit_code`].
pub fn install<S>(format: LogFormat) -> Box<dyn Layer<S> + Send + Sync>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    let _ = INSTALLED.set(format);
    fmt_layer(format, io::stdout)
}

/// Turn the outcome of a service run into its exit code.
///
/// With JSON logs a failure is written as one event, with its causes on the same line. It
/// goes straight to standard output: the reason a service stopped must be visible when a
/// filter drops everything else, and when starting the subscriber is what failed.
/// Otherwise the error is returned, and Rust prints it with its causes as before.
///
/// A planned restart is reported as information in both formats. It still exits with a
/// failure code, because some supervisors only restart a service that failed.
///
/// # Errors
/// Returns the run's own error when JSON logging is not in use or cannot be written.
pub fn exit_code(result: anyhow::Result<()>) -> anyhow::Result<ExitCode> {
    match result {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(err) if INSTALLED.get() == Some(&LogFormat::Json) => {
            match writeln!(io::stdout(), "{}", final_event(&err)) {
                Ok(()) => Ok(ExitCode::FAILURE),
                Err(_) => Err(err),
            }
        }
        Err(err) if is_planned_restart(&err) => {
            match writeln!(io::stderr(), "{PLANNED_RESTART}: {err:#}") {
                Ok(()) => Ok(ExitCode::FAILURE),
                Err(_) => Err(err),
            }
        }
        Err(err) => Err(err),
    }
}

/// The exit status of a service whose settings can never work as they are. The command line
/// parser ends with the same number, so a supervisor can tell both from a server that is away
/// for a while, and not try again.
pub const WRONG_SETTINGS: u8 = 2;

/// Report why the settings were refused before the service did anything, in the format of
/// [`exit_code`], and return [`WRONG_SETTINGS`].
///
/// An [`io::Error`] among the causes means that the refusal depends on something outside the
/// settings, such as a file that is not there yet or a name that does not resolve. That can
/// become right by itself, so it ends like every other failure and a supervisor tries again.
///
/// # Errors
/// Returns the refusal itself when it cannot be written, or when it may pass.
pub fn wrong_settings(err: anyhow::Error) -> anyhow::Result<ExitCode> {
    if err.chain().any(<dyn std::error::Error>::is::<io::Error>) {
        return exit_code(Err(err));
    }
    let written = if INSTALLED.get() == Some(&LogFormat::Json) {
        writeln!(io::stdout(), "{}", final_event(&err))
    } else {
        writeln!(io::stderr(), "Error: {err:?}")
    };
    match written {
        Ok(()) => Ok(ExitCode::from(WRONG_SETTINGS)),
        Err(_) => Err(err),
    }
}

const PLANNED_RESTART: &str = "service stopped for a planned restart";

fn is_planned_restart(err: &anyhow::Error) -> bool {
    err.downcast_ref::<ShutdownSignal>()
        .is_some_and(|signal| signal.is_planned_restart())
}

/// The end of the run in the shape of every other JSON event.
fn final_event(err: &anyhow::Error) -> serde_json::Value {
    let mut timestamp = String::new();
    let _ = SystemTime.format_time(&mut Writer::new(&mut timestamp));
    let (level, fields) = if is_planned_restart(err) {
        (
            "INFO",
            serde_json::json!({"message": PLANNED_RESTART, "reason": format!("{err:#}")}),
        )
    } else {
        (
            "ERROR",
            serde_json::json!({
                "message": "service stopped with an error",
                "error": format!("{err:#}"),
            }),
        )
    };
    serde_json::json!({"timestamp": timestamp, "level": level, "fields": fields})
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_support::logs::Recording;
    use tracing_subscriber::layer::SubscriberExt;

    fn logged(format: LogFormat, run: impl FnOnce()) -> anyhow::Result<String> {
        let recording = Recording::new(|sink| {
            tracing_subscriber::Registry::default().with(fmt_layer(format, move || sink.clone()))
        });
        tracing::dispatcher::with_default(&recording.subscriber(), run);
        // The callers look for what they wrote.
        recording.text("")
    }

    fn event() {
        let span = tracing::info_span!(
            "http.request",
            request_id = "req-1",
            status = tracing::field::Empty
        );
        let _entered = span.enter();
        span.record("status", 503);
        tracing::error!(
            latency_ms = 32,
            error = "first\nsecond",
            "work \u{1b}[31mfailed\nbadly"
        );
    }

    #[test]
    fn only_a_planned_restart_is_not_logged_as_an_error() {
        let last = |signal: ShutdownSignal| {
            final_event(&anyhow::Error::from(signal).context("API server stopped"))
        };
        let planned = last(ShutdownSignal::AgentTokenReplaced(None));
        let text = |event: &serde_json::Value, pointer: &str| {
            event
                .pointer(pointer)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        };
        assert_eq!(text(&planned, "/level").as_deref(), Some("INFO"));
        assert_eq!(text(&planned, "/fields/error"), None, "{planned}");
        assert_eq!(
            text(&planned, "/fields/reason").as_deref(),
            Some("API server stopped: Shutdown requested: openbao_agent_token_replaced")
        );
        for failure in [
            ShutdownSignal::TokenRenewalFailed(None),
            ShutdownSignal::DbLeaseRenewalFailed(None),
            ShutdownSignal::TokenExhausted(None),
            ShutdownSignal::DbLeaseExhausted(None),
            ShutdownSignal::DatabaseHealthcheckFailed,
        ] {
            let event = last(failure);
            assert_eq!(text(&event, "/level").as_deref(), Some("ERROR"));
            assert!(text(&event, "/fields/error").is_some(), "{event}");
        }
    }

    #[test]
    fn json_event_is_one_line_with_its_span_fields() -> anyhow::Result<()> {
        let output = logged(LogFormat::Json, event)?;
        assert_eq!(output.lines().count(), 1, "{output}");
        assert!(!output.contains('\u{1b}'), "{output}");
        let line: serde_json::Value = serde_json::from_str(&output)?;
        for (pointer, expected) in [
            ("/level", serde_json::json!("ERROR")),
            ("/fields/latency_ms", serde_json::json!(32)),
            ("/fields/error", serde_json::json!("first\nsecond")),
            ("/spans/0/name", serde_json::json!("http.request")),
            ("/spans/0/request_id", serde_json::json!("req-1")),
            ("/spans/0/status", serde_json::json!(503)),
        ] {
            assert_eq!(
                line.pointer(pointer),
                Some(&expected),
                "{pointer}: {output}"
            );
        }
        assert!(line.get("timestamp").is_some(), "{output}");
        assert!(line.pointer("/fields/message").is_some(), "{output}");
        Ok(())
    }

    #[test]
    fn pretty_event_keeps_several_lines() -> anyhow::Result<()> {
        let output = logged(LogFormat::Pretty, event)?;
        assert!(output.lines().count() > 1, "{output}");
        Ok(())
    }

    /// A field may share a name with the event's own members without repeating a key.
    #[test]
    fn json_event_fields_never_collide_with_its_own_members() -> anyhow::Result<()> {
        let output = logged(LogFormat::Json, || {
            tracing::error!(timestamp = "mine", level = "mine", spans = "mine", "event");
        })?;
        for key in ["timestamp", "level", "spans"] {
            let line: serde_json::Value = serde_json::from_str(&output)?;
            assert_eq!(
                line.pointer(&format!("/fields/{key}")),
                Some(&serde_json::json!("mine")),
                "{output}"
            );
            assert_ne!(line.get(key), Some(&serde_json::json!("mine")), "{output}");
        }
        Ok(())
    }

    /// Only a refusal that no later start can change ends with the status of its own.
    #[test]
    fn wrong_settings_leave_what_may_pass_to_the_supervisor() -> anyhow::Result<()> {
        let missing = || anyhow::Error::from(io::Error::from(io::ErrorKind::NotFound));
        for may_pass in [missing(), missing().context("cannot read --some-file")] {
            assert!(wrong_settings(may_pass).is_err());
        }
        let refused = wrong_settings(anyhow::anyhow!("out of range").context("--some-limit"))?;
        assert_eq!(refused, ExitCode::from(WRONG_SETTINGS));
        Ok(())
    }

    #[test]
    fn log_format_accepts_only_its_documented_values() {
        for value in LogFormat::VALUES {
            assert!(value.parse::<LogFormat>().is_ok(), "{value}");
        }
        for value in ["", "JSON", "text"] {
            assert!(value.parse::<LogFormat>().is_err(), "{value}");
        }
    }
}
