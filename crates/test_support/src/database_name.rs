//! Waits until OpenBao can look up the name of a PostgreSQL container.
//!
//! OpenBao connects to a database as soon as the connection is configured. On a busy computer the
//! container network may not know the name of the container yet. Only that failure is worth another
//! try: after any other one, such as a wrong password, the configuration itself has to change.

use tokio::time::{Duration, Instant, sleep};

/// How long the name may stay unknown, and the pause between two tries.
const WAIT: Duration = Duration::from_secs(60);
const PAUSE: Duration = Duration::from_millis(500);

/// Repeats `attempt` while OpenBao answers that it cannot look up `host`, for a minute at most.
/// `answer` gets the text of OpenBao out of an error.
///
/// # Errors
/// Returns any other error of `attempt` at once, and the last one when the time is over.
pub async fn once_resolved<T, E, F>(
    host: &str,
    answer: impl Fn(&E) -> String,
    attempt: impl FnMut() -> F,
) -> Result<T, E>
where
    F: Future<Output = Result<T, E>>,
{
    once_resolved_within(WAIT, PAUSE, host, answer, attempt).await
}

/// No try starts later than `wait` after the first.
async fn once_resolved_within<T, E, F>(
    wait: Duration,
    pause: Duration,
    host: &str,
    answer: impl Fn(&E) -> String,
    mut attempt: impl FnMut() -> F,
) -> Result<T, E>
where
    F: Future<Output = Result<T, E>>,
{
    let start = Instant::now();
    loop {
        match attempt().await {
            Err(error)
                if is_unresolved(&answer(&error), host) && start.elapsed() + pause < wait =>
            {
                sleep(pause).await;
            }
            result => return result,
        }
    }
}

/// Whether the lookup of `host` failed. A connection can end with `i/o timeout` too, and then OpenBao
/// names the address of the server instead. Resolvers say `server misbehaving` when they can't answer.
pub(crate) fn is_unresolved(answer: &str, host: &str) -> bool {
    answer
        .split_once(&format!("lookup {host} on "))
        .is_some_and(|(_, reason)| {
            ["no such host", "i/o timeout", "server misbehaving"]
                .iter()
                .any(|known| reason.contains(known))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);
    /// As OpenBao reports them, with the names and addresses of a test network.
    const UNKNOWN: &str = "error verifying connection: failed to connect to `user=postgres database=permesi`: hostname resolving error: lookup postgres-1 on 10.89.0.1:53: no such host";
    const SILENT: &str = "error verifying connection: failed to connect to `user=postgres database=permesi`: hostname resolving error: lookup postgres-1 on 10.89.0.1:53: read udp 10.89.0.3:51000->10.89.0.1:53: i/o timeout";
    const HELPLESS: &str = "error verifying connection: failed to connect to `user=postgres database=permesi`: hostname resolving error: lookup postgres-1 on 10.89.0.1:53: server misbehaving";

    #[tokio::test]
    async fn once_resolved_waits_for_the_name() {
        let mut errors = [UNKNOWN, SILENT, HELPLESS].into_iter();
        let mut tries = 0;
        let result = once_resolved_within(
            MINUTE,
            Duration::ZERO,
            "postgres-1",
            ToString::to_string,
            || {
                tries += 1;
                let error = errors.next();
                async move { error.map_or(Ok("configured"), Err) }
            },
        )
        .await;
        assert_eq!(result, Ok("configured"));
        assert_eq!(tries, 4);
    }

    #[tokio::test]
    async fn once_resolved_gives_up_after_its_time() {
        let (wait, pause) = (Duration::from_secs(1), Duration::from_millis(10));
        let mut tries = 0;
        let start = Instant::now();
        let result = once_resolved_within(wait, pause, "postgres-1", ToString::to_string, || {
            tries += 1;
            async { Err::<(), _>(HELPLESS) }
        })
        .await;
        assert_eq!(result, Err(HELPLESS));
        assert!(tries >= 2, "{tries} tries");
        assert!(start.elapsed() < MINUTE / 2);
    }

    #[tokio::test]
    async fn once_resolved_fails_at_once_on_other_errors() {
        for error in [
            "dial error: dial tcp 10.89.0.2:5432: i/o timeout",
            "dial error: dial tcp 10.89.0.2:5432: connect: connection refused",
            "failed SASL auth: FATAL: password authentication failed for user \"postgres\" (SQLSTATE 28P01)",
            "permission denied",
            "server misbehaving",
            "lookup postgres-1 on 10.89.0.1:53: something else",
            "lookup postgres-12 on 10.89.0.1:53: no such host",
            "lookup openbao.example on 10.89.0.1:53: server misbehaving",
        ] {
            let mut tries = 0;
            let result = once_resolved_within(
                MINUTE,
                Duration::ZERO,
                "postgres-1",
                ToString::to_string,
                || {
                    tries += 1;
                    async { Err::<(), _>(error) }
                },
            )
            .await;
            assert_eq!(result, Err(error));
            assert_eq!(tries, 1, "{error}");
        }
    }
}
