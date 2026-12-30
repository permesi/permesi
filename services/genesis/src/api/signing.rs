//! What the signatures of real tokens say about whether this replica can sign.
//!
//! Flow Overview: every request to sign leaves its result here. The health monitor asks every five
//! seconds and trusts a good result for a minute. Only without one does it ask OpenBao for a
//! signature of its own, so an idle replica makes one a minute and a busy one makes none.
//!
//! A signature that failed, timed out or was abandoned withdraws the trust, and so does a success
//! that was already under way when another failed. The monitor then asks OpenBao until it works.

use std::{
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

/// How long one success stands for the next ones, and so how long an idle replica may need to
/// notice that it can't sign any more, next to the interval of the monitor.
const TRUSTED_FOR: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
struct Results {
    /// When the newest signature that worked was asked for.
    worked: Option<Instant>,
    failed: Option<Instant>,
}

/// Results of the signatures of one replica.
#[derive(Debug, Default)]
pub(super) struct SigningHealth(Mutex<Results>);

impl SigningHealth {
    /// Whether a recent signature shows that signing works, so that nobody has to ask.
    pub(super) fn proven(&self, now: Instant) -> bool {
        self.results()
            .worked
            .is_some_and(|at| now.saturating_duration_since(at) < TRUSTED_FOR)
    }

    /// Starts to record one signature. It counts as failed unless [`Attempt::worked`] is called.
    pub(super) fn attempt(&self, now: Instant) -> Attempt<'_> {
        Attempt {
            health: self,
            started: now,
            worked: false,
        }
    }

    fn results(&self) -> std::sync::MutexGuard<'_, Results> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One signature under way.
pub(super) struct Attempt<'a> {
    health: &'a SigningHealth,
    started: Instant,
    worked: bool,
}

impl Attempt<'_> {
    pub(super) fn worked(mut self) {
        self.worked = true;
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        let mut results = self.health.results();
        if !self.worked {
            results.failed = Some(Instant::now());
            results.worked = None;
        } else if results.failed.is_none_or(|failed| failed < self.started) {
            results.worked = results.worked.max(Some(self.started));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_health_trusts_a_success_for_a_minute() {
        let health = SigningHealth::default();
        let start = Instant::now();
        assert!(!health.proven(start), "nothing was signed yet");
        health.attempt(start).worked();
        assert!(health.proven(start + Duration::from_secs(59)));
        assert!(!health.proven(start + TRUSTED_FOR));
    }

    #[test]
    fn signing_health_ends_with_a_failed_or_abandoned_signature() {
        let health = SigningHealth::default();
        let start = Instant::now();
        health.attempt(start).worked();
        // The caller went away, or OpenBao did not answer in time.
        drop(health.attempt(start));
        assert!(!health.proven(start));
        let later = Instant::now() + Duration::from_millis(1);
        health.attempt(later).worked();
        assert!(health.proven(later));
    }

    #[test]
    fn signing_health_ignores_a_success_older_than_a_failure() {
        let health = SigningHealth::default();
        let slow = health.attempt(Instant::now());
        drop(health.attempt(Instant::now()));
        slow.worked();
        assert!(!health.proven(Instant::now()));
    }
}
