//! What the traffic page makes of the same numbers as the dashboard: sign-ins, one sentence about
//! the whole replica, and the draft of the request limits.
//!
//! Security boundary: checking a draft only saves a request. The server checks the bounds and the
//! elevation of the operator again.

use super::{Slot, Totals};
use serde::{Deserialize, Serialize};

/// Sign-ins of some slots together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignIns {
    /// Sign-ins with a password that began here.
    pub entered: u64,
    /// Sign-ins that ended here with the right password. A second step may still have followed.
    /// With several replicas they can have begun at another one.
    pub completed: u64,
    /// Passkeys and providers that worked.
    pub others: u64,
    /// Refused attempts with anything but a password, second steps included.
    pub refused: u64,
}

impl SignIns {
    #[must_use]
    pub fn of(slots: &[Slot]) -> Self {
        let mut sum = Self::default();
        for (method, result, count) in slots.iter().flat_map(|slot| &slot.sign_ins) {
            let count = u64::from(*count);
            let worked = matches!(result.as_str(), "success" | "second_factor_required");
            match (method.as_str(), result.as_str()) {
                ("password", "started") => sum.entered += count,
                ("password", _) if worked => sum.completed += count,
                ("password", _) => {}
                (_, "failed") => sum.refused += count,
                // The second step belongs to a sign-in that is counted already.
                ("totp" | "security_key" | "recovery_code", _) => {}
                _ if worked => sum.others += count,
                _ => {}
            }
        }
        sum
    }

    /// More beginnings than ends. The browser finds out that a password is wrong and stops, so on
    /// a single replica these are mostly wrong passwords.
    #[must_use]
    pub const fn unfinished(&self) -> u64 {
        self.entered.saturating_sub(self.completed)
    }

    /// Whether most sign-ins with a password had no result, by the numbers of the alert in the metrics guide.
    #[must_use]
    pub const fn guessing(&self) -> bool {
        self.entered > 20 && self.completed * 4 <= self.entered
    }
}

/// How the replica copes, most urgent first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coping {
    Failing,
    Limiting,
    Guessing,
    /// Some server errors, too few for an alarm.
    Errors,
    /// No request at all, which proves nothing.
    Quiet,
    Calm,
}

impl Coping {
    #[must_use]
    pub const fn of(totals: &Totals, sign_ins: &SignIns) -> Self {
        if totals.failing() {
            Self::Failing
        } else if totals.refused > 0 {
            Self::Limiting
        } else if sign_ins.guessing() {
            Self::Guessing
        } else if totals.failed > 0 {
            Self::Errors
        } else if totals.requests == 0 {
            Self::Quiet
        } else {
            Self::Calm
        }
    }

    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Failing => "failing",
            Self::Limiting => "limiting",
            Self::Guessing => "guessing",
            Self::Errors => "errors",
            Self::Quiet => "quiet",
            Self::Calm => "calm",
        }
    }
}

/// Readable name of a background task, and what stops while it does not run. A task of a newer
/// server gets a name without a claim.
#[must_use]
pub fn task_text(task: &str) -> (&'static str, &'static str) {
    match task {
        "admission_keys" => (
            "Public keys of Genesis",
            "Without fresh keys nobody can start signing in after a few minutes.",
        ),
        "network_bans" => (
            "List of banned networks",
            "New bans may not work on this replica yet.",
        ),
        "human_check_mode" => (
            "Setting of the human check",
            "A change of the human check may not have reached this replica.",
        ),
        "request_limits" => (
            "Request limits",
            "A change of the limits below may not have reached this replica.",
        ),
        "sign_out_messages" => (
            "Sign-out messages to applications",
            "Applications may hear late that somebody signed out.",
        ),
        "sign_in_activity_cleanup" => (
            "Removal of old sign-in activity",
            "Entries stay longer than they should.",
        ),
        "used_admissions_cleanup" => (
            "Removal of used entry tokens",
            "Entries stay longer than they should.",
        ),
        _ => ("Another task", "Look for its errors in the log."),
    }
}

/// A limit in requests per second of one replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limit {
    /// The setting the server started with.
    pub default: u32,
    /// What an operator chose instead.
    pub requested: Option<u32>,
    pub effective: u32,
    pub min: u32,
    pub max: u32,
}

impl Limit {
    /// What `text` asks for: `Ok(None)` is the setting of the server, also when somebody types its
    /// number, so that a later change of that setting is followed.
    ///
    /// # Errors
    ///
    /// Anything but a whole number within the bounds is refused.
    pub fn parse(&self, text: &str) -> Result<Option<u32>, OutOfBounds> {
        match text.trim().parse::<u32>() {
            Ok(value) if value == self.effective => Ok(self.requested),
            Ok(value) if value == self.default => Ok(None),
            Ok(value) if (self.min..=self.max).contains(&value) => Ok(Some(value)),
            _ => Err(OutOfBounds),
        }
    }

    /// The limit that `requested` leads to.
    #[must_use]
    pub fn after(&self, requested: Option<u32>) -> u32 {
        requested.unwrap_or(self.default)
    }

    #[must_use]
    pub fn lowers(&self, requested: Option<u32>) -> bool {
        self.after(requested) < self.effective
    }
}

/// The text is no number that the server would accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutOfBounds;

/// Both limits as the server sends them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestLimits {
    /// Names the change these limits come from. A new change has to name it too, so that nobody
    /// decides about numbers that are no longer in force.
    pub revision: i64,
    /// Requests of people.
    pub public: Limit,
    /// Requests of applications.
    pub protocol: Limit,
    pub changed_at: Option<String>,
}

/// Both limits as the server takes them. Nothing means the setting of the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct RequestLimitsChange {
    pub revision: i64,
    pub public: Option<u32>,
    pub protocol: Option<u32>,
}

impl RequestLimits {
    /// What is in force now, in the form of a change.
    #[must_use]
    pub const fn current(&self) -> RequestLimitsChange {
        RequestLimitsChange {
            revision: self.revision,
            public: self.public.requested,
            protocol: self.protocol.requested,
        }
    }

    /// Whether `change` turns away more requests than now, which people notice.
    #[must_use]
    pub fn lowered_by(&self, change: RequestLimitsChange) -> bool {
        self.public.lowers(change.public) || self.protocol.lowers(change.protocol)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign_ins(entries: &[(&str, &str, u32)]) -> SignIns {
        SignIns::of(&[Slot {
            sign_ins: entries
                .iter()
                .map(|(method, result, count)| ((*method).into(), (*result).into(), *count))
                .collect(),
            ..Slot::default()
        }])
    }

    #[test]
    fn sign_ins_count_a_second_step_only_once() {
        let sum = sign_ins(&[
            ("password", "started", 9),
            ("password", "second_factor_required", 3),
            ("password", "success", 4),
            ("totp", "success", 3),
            ("totp", "failed", 1),
            ("passkey", "success", 5),
            ("google", "failed", 2),
        ]);
        assert_eq!(
            sum,
            SignIns {
                entered: 9,
                completed: 7,
                others: 5,
                refused: 3
            }
        );
        assert_eq!(sum.unfinished(), 2);
        assert!(!sum.guessing());
        assert!(sign_ins(&[("password", "started", 21), ("password", "success", 5)]).guessing());
    }

    #[test]
    fn coping_names_the_most_urgent_state() {
        let guessing = SignIns {
            entered: 100,
            ..SignIns::default()
        };
        let mut totals = Totals::default();
        assert_eq!(Coping::of(&totals, &SignIns::default()), Coping::Quiet);
        totals.requests = 19;
        assert_eq!(Coping::of(&totals, &SignIns::default()), Coping::Calm);
        totals.failed = 19;
        assert_eq!(Coping::of(&totals, &SignIns::default()), Coping::Errors);
        totals = Totals::default();
        assert_eq!(Coping::of(&totals, &guessing), Coping::Guessing);
        totals.refused = 1;
        assert_eq!(Coping::of(&totals, &guessing), Coping::Limiting);
        totals.requests = 100;
        totals.failed = 6;
        assert_eq!(Coping::of(&totals, &guessing), Coping::Failing);
    }

    #[test]
    fn limit_takes_only_whole_numbers_within_its_bounds() {
        let limit = Limit {
            default: 128,
            requested: Some(200),
            effective: 200,
            min: 64,
            max: 1024,
        };
        for refused in ["", "63", "1025", "-1", "64.5", "1e2", "99999999999"] {
            assert_eq!(limit.parse(refused), Err(OutOfBounds), "{refused}");
        }
        assert_eq!(limit.parse(" 64 "), Ok(Some(64)));
        assert_eq!(limit.parse("1024"), Ok(Some(1024)));
        assert_eq!(limit.parse("200"), Ok(Some(200)));
        assert_eq!(limit.parse("128"), Ok(None));
        assert!(limit.lowers(None));
        assert!(!limit.lowers(Some(201)));
        // A server setting outside the bounds stays usable.
        let small = Limit {
            default: 8,
            requested: None,
            effective: 8,
            ..limit
        };
        assert_eq!(small.parse("8"), Ok(None));
    }
}
