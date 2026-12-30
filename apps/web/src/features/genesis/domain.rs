//! Pure state classification for Genesis health, public PASERK signing keys, and
//! key-acceptance checks against Permesi.
//!
//! ## Flow Overview
//!
//! 1. The operator's browser sends unauthenticated `GET /health` and `GET /paserk.json`
//!    requests directly to the configured `token_base_url` without cookies or custom headers.
//! 2. [`classify_health`] maps the `/health` answer into one of six explicit states, including
//!    `503` unavailability, older pre-`0.7.3` Genesis instances without `version`, network
//!    unreachability from the browser, and unrecognized responses.
//! 3. [`classify_keyset`] validates the PASETO `v4.public` keyset and preserves `429`
//!    `Retry-After` guidance without treating rate limiting as an outage.
//! 4. [`check_key_alignment`] warns when Permesi reports `admission_key_ids` that do not
//!    contain Genesis's `active_kid`, and makes no claim when `admission_key_ids` is absent.
//!
//! These helpers control operator status presentation only and never handle private keys,
//! admission tokens, or session credentials.

use serde::{Deserialize, Serialize};

#[path = "monitor.rs"]
pub mod monitor;

const LEGACY_VERSION_LABEL: &str = "Not reported (older than 0.7.3)";

/// Browser-independent outcome of an unauthenticated HTTP `GET` to Genesis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Genesis (or an intermediary at its address) returned an HTTP response.
    Answered {
        status: u16,
        retry_after_seconds: Option<u32>,
        body: String,
    },
    /// The browser could not complete the request due to a network, TLS, CORS, or timeout error.
    Unreachable { timed_out: bool },
}

/// Health of Genesis as observed directly from the operator's browser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HealthState {
    /// Waiting for `/health` to settle.
    Checking,
    /// Genesis answered `200` with `"status": "ok"` and reported its release version.
    Live { version: String, commit: String },
    /// Genesis answered `200` with `"status": "ok"`, without `version` (before `0.7.3`).
    LiveWithoutVersion { commit: String },
    /// Genesis answered `503` with its health payload and `"status": "unavailable"`.
    Unavailable {
        version: Option<String>,
        commit: String,
    },
    /// Genesis could not be reached from this browser.
    Unreachable { timed_out: bool },
    /// The configured address is invalid or returned a status/body that is not Genesis `/health`.
    Unrecognized { status: Option<u16> },
}

impl HealthState {
    /// Stable slug exposed on `data-state` for diagnostics and browser assertions.
    #[must_use]
    pub const fn slug(&self) -> &'static str {
        match self {
            Self::Checking => "checking",
            Self::Live { .. } => "live",
            Self::LiveWithoutVersion { .. } => "live-no-version",
            Self::Unavailable { .. } => "unavailable",
            Self::Unreachable { .. } => "unreachable",
            Self::Unrecognized { .. } => "unrecognized",
        }
    }

    /// True when Genesis answered `200` with `"status": "ok"`.
    #[must_use]
    pub const fn is_live(&self) -> bool {
        matches!(self, Self::Live { .. } | Self::LiveWithoutVersion { .. })
    }

    /// True when Genesis is unavailable, unreachable, or returning an unrecognized response.
    #[must_use]
    pub const fn is_bad(&self) -> bool {
        matches!(
            self,
            Self::Unavailable { .. } | Self::Unreachable { .. } | Self::Unrecognized { .. }
        )
    }

    /// Short status label paired with a semantic badge icon.
    #[must_use]
    pub const fn badge_label(&self) -> &'static str {
        match self {
            Self::Checking => "Checking",
            Self::Live { .. } | Self::LiveWithoutVersion { .. } => "Live",
            Self::Unavailable { .. } => "Unavailable",
            Self::Unreachable { .. } => "Not reachable",
            Self::Unrecognized { .. } => "Unexpected answer",
        }
    }

    /// Human-readable version text for the Genesis summary table.
    #[must_use]
    pub fn version_label(&self) -> &str {
        match self {
            Self::Checking => "Checking…",
            Self::Live { version, .. } => version.as_str(),
            Self::LiveWithoutVersion { .. } => LEGACY_VERSION_LABEL,
            Self::Unavailable { version, .. } => version.as_deref().unwrap_or(LEGACY_VERSION_LABEL),
            Self::Unreachable { .. } | Self::Unrecognized { .. } => "Unknown",
        }
    }

    /// Build commit hash when Genesis returned a structured health body.
    #[must_use]
    pub fn commit(&self) -> Option<&str> {
        match self {
            Self::Live { commit, .. }
            | Self::LiveWithoutVersion { commit }
            | Self::Unavailable { commit, .. } => Some(commit.as_str()),
            Self::Checking | Self::Unreachable { .. } | Self::Unrecognized { .. } => None,
        }
    }
}

/// One public Ed25519 verification key published in Genesis `/paserk.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicSigningKey {
    /// PASERK key identifier (`k4.pid.…`).
    pub kid: String,
    /// Public PASERK key material (`k4.public.…`), when included in the payload.
    #[serde(default)]
    pub paserk: Option<String>,
}

/// Validated PASETO `v4.public` keyset returned by Genesis `/paserk.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaserkKeyset {
    /// Identifier of the key Genesis currently uses to sign new entry tokens.
    pub active_kid: String,
    /// All public keys currently published by Genesis.
    pub keys: Vec<PublicSigningKey>,
}

/// State of fetching Genesis's public signing keys (`/paserk.json`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeysetState {
    /// Waiting for `/paserk.json` to settle.
    Checking,
    /// Validated `v4.public` keyset with a non-empty `active_kid` present in `keys`.
    Loaded(PaserkKeyset),
    /// Genesis shed load with `429 Too Many Requests` and optional `Retry-After` seconds.
    RateLimited { retry_after_seconds: Option<u32> },
    /// The browser could not reach `/paserk.json`.
    Unreachable { timed_out: bool },
    /// Genesis returned a non-success HTTP status other than `429`.
    HttpError { status: u16 },
    /// The response was not a valid `v4.public` PASERK keyset.
    Unrecognized,
}

/// Whether Permesi accepts the signing key Genesis currently uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyAlignment {
    /// Either `admission_key_ids` was absent/null or Genesis's keyset is not loaded.
    Unknown,
    /// Permesi's `admission_key_ids` contains Genesis's `active_kid`.
    Accepted,
    /// Genesis signs with `active_kid`, which Permesi does not accept.
    Mismatch {
        active_kid: String,
        accepted_key_ids: Vec<String>,
    },
}

impl KeyAlignment {
    /// Stable slug exposed on `data-key-alignment`.
    #[must_use]
    pub const fn slug(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Accepted => "accepted",
            Self::Mismatch { .. } => "mismatch",
        }
    }
}

#[derive(Deserialize)]
struct RawHealthPayload {
    #[serde(default)]
    version: Option<String>,
    commit: String,
    status: String,
}

#[derive(Deserialize)]
struct RawPaserkKeyset {
    version: String,
    purpose: String,
    active_kid: String,
    keys: Vec<PublicSigningKey>,
}

/// Maps a raw `/health` response into a [`HealthState`].
#[must_use]
pub fn classify_health(outcome: &ProbeOutcome) -> HealthState {
    match outcome {
        ProbeOutcome::Unreachable { timed_out } => HealthState::Unreachable {
            timed_out: *timed_out,
        },
        ProbeOutcome::Answered { status, body, .. } => {
            let Ok(payload) = serde_json::from_str::<RawHealthPayload>(body) else {
                return HealthState::Unrecognized {
                    status: Some(*status),
                };
            };
            let commit = payload.commit.trim().to_owned();
            if commit.is_empty() {
                return HealthState::Unrecognized {
                    status: Some(*status),
                };
            }
            let version = payload
                .version
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty());

            match (*status, payload.status.trim()) {
                (200, "ok") => match version {
                    Some(version) => HealthState::Live { version, commit },
                    None => HealthState::LiveWithoutVersion { commit },
                },
                (503, "unavailable") => HealthState::Unavailable { version, commit },
                _ => HealthState::Unrecognized {
                    status: Some(*status),
                },
            }
        }
    }
}

/// Maps a raw `/paserk.json` response into a [`KeysetState`].
#[must_use]
pub fn classify_keyset(outcome: &ProbeOutcome) -> KeysetState {
    match outcome {
        ProbeOutcome::Unreachable { timed_out } => KeysetState::Unreachable {
            timed_out: *timed_out,
        },
        ProbeOutcome::Answered {
            status: 429,
            retry_after_seconds,
            ..
        } => KeysetState::RateLimited {
            retry_after_seconds: *retry_after_seconds,
        },
        ProbeOutcome::Answered {
            status: 200, body, ..
        } => parse_keyset_body(body).map_or(KeysetState::Unrecognized, KeysetState::Loaded),
        ProbeOutcome::Answered { status, .. } => KeysetState::HttpError { status: *status },
    }
}

fn parse_keyset_body(body: &str) -> Option<PaserkKeyset> {
    let raw: RawPaserkKeyset = serde_json::from_str(body).ok()?;
    if raw.version != "v4" || raw.purpose != "public" {
        return None;
    }
    let active_kid = raw.active_kid.trim().to_owned();
    if active_kid.is_empty() || raw.keys.is_empty() {
        return None;
    }
    let mut keys = Vec::with_capacity(raw.keys.len());
    for entry in raw.keys {
        let kid = entry.kid.trim().to_owned();
        if kid.is_empty() {
            return None;
        }
        let paserk = entry
            .paserk
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        keys.push(PublicSigningKey { kid, paserk });
    }
    if !keys.iter().any(|entry| entry.kid == active_kid) {
        return None;
    }
    Some(PaserkKeyset { active_kid, keys })
}

/// Compares Genesis's active signing key with the key IDs Permesi accepts.
///
/// When `accepted_key_ids` is `None` (an older Permesi that omits the field), returns
/// [`KeyAlignment::Unknown`] so the UI makes no claim and shows no false warning.
/// When `accepted_key_ids` is `Some` and empty (`null` or `[]`), Permesi accepts no
/// admission signing keys at all, which always returns [`KeyAlignment::Mismatch`] even
/// before Genesis's keyset settles.
#[must_use]
pub fn check_key_alignment(
    keyset: &KeysetState,
    accepted_key_ids: Option<&[String]>,
) -> KeyAlignment {
    let Some(accepted) = accepted_key_ids else {
        return KeyAlignment::Unknown;
    };
    let normalized: Vec<String> = accepted
        .iter()
        .map(|kid| kid.trim().to_owned())
        .filter(|kid| !kid.is_empty())
        .collect();
    if normalized.is_empty() {
        let active_kid = match keyset {
            KeysetState::Loaded(loaded) => loaded.active_kid.clone(),
            _ => String::new(),
        };
        return KeyAlignment::Mismatch {
            active_kid,
            accepted_key_ids: Vec::new(),
        };
    }
    let KeysetState::Loaded(loaded) = keyset else {
        return KeyAlignment::Unknown;
    };
    if normalized.iter().any(|kid| kid == &loaded.active_kid) {
        return KeyAlignment::Accepted;
    }
    KeyAlignment::Mismatch {
        active_kid: loaded.active_kid.clone(),
        accepted_key_ids: normalized,
    }
}

/// Validates and normalizes `token_base_url` to an `http://` or `https://` base without
/// queries, fragments, trailing slashes, whitespace, control characters, or embedded userinfo (`user:pass@`).
#[must_use]
pub fn safe_origin(token_base_url: &str) -> Option<String> {
    let trimmed = token_base_url.trim().trim_end_matches('/');
    let rest = strip_http_scheme(trimmed)?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || trimmed.contains(['?', '#'])
        || trimmed
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Builds the `<Genesis address>/paserk.json` link when `token_base_url` is a safe HTTP(S) URL.
#[must_use]
pub fn paserk_url(token_base_url: &str) -> Option<String> {
    safe_origin(token_base_url).map(|base| format!("{base}/paserk.json"))
}

fn strip_http_scheme(url: &str) -> Option<&str> {
    if url
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        url.get(8..)
    } else if url
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        url.get(7..)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{
        HealthState, KeyAlignment, KeysetState, PaserkKeyset, ProbeOutcome, PublicSigningKey,
        check_key_alignment, classify_health, classify_keyset, paserk_url, safe_origin,
    };

    fn answered(status: u16, body: &str) -> ProbeOutcome {
        ProbeOutcome::Answered {
            status,
            retry_after_seconds: None,
            body: body.to_owned(),
        }
    }

    #[test]
    fn classify_health_recognizes_live_genesis_with_version() {
        let state = classify_health(&answered(
            200,
            r#"{"version":"0.7.3","commit":"1a2b3c4","status":"ok"}"#,
        ));
        assert_eq!(
            state,
            HealthState::Live {
                version: "0.7.3".to_owned(),
                commit: "1a2b3c4".to_owned(),
            }
        );
        assert!(state.is_live());
        assert!(!state.is_bad());
        assert_eq!(state.slug(), "live");
        assert_eq!(state.badge_label(), "Live");
        assert_eq!(state.version_label(), "0.7.3");
        assert_eq!(state.commit(), Some("1a2b3c4"));
    }

    #[test]
    fn classify_health_recognizes_older_genesis_without_version() {
        for body in [
            r#"{"commit":"abc1234","status":"ok"}"#,
            r#"{"version":null,"commit":"abc1234","status":"ok"}"#,
            r#"{"version":"   ","commit":"abc1234","status":"ok"}"#,
        ] {
            let state = classify_health(&answered(200, body));
            assert_eq!(
                state,
                HealthState::LiveWithoutVersion {
                    commit: "abc1234".to_owned(),
                },
                "{body}"
            );
            assert!(state.is_live());
            assert!(!state.is_bad());
            assert_eq!(state.slug(), "live-no-version");
            assert_eq!(state.version_label(), "Not reported (older than 0.7.3)");
        }
    }

    #[test]
    fn classify_health_recognizes_503_unavailable_with_or_without_version() {
        let current = classify_health(&answered(
            503,
            r#"{"version":"0.7.3","commit":"deadbeef","status":"unavailable"}"#,
        ));
        assert_eq!(
            current,
            HealthState::Unavailable {
                version: Some("0.7.3".to_owned()),
                commit: "deadbeef".to_owned(),
            }
        );
        assert!(current.is_bad());
        assert!(!current.is_live());
        assert_eq!(current.version_label(), "0.7.3");

        let older = classify_health(&answered(
            503,
            r#"{"commit":"deadbeef","status":"unavailable"}"#,
        ));
        assert_eq!(
            older,
            HealthState::Unavailable {
                version: None,
                commit: "deadbeef".to_owned(),
            }
        );
        assert!(older.is_bad());
        assert_eq!(older.version_label(), "Not reported (older than 0.7.3)");
    }

    #[test]
    fn classify_health_reports_unreachable_and_timeout() {
        for timed_out in [false, true] {
            let state = classify_health(&ProbeOutcome::Unreachable { timed_out });
            assert_eq!(state, HealthState::Unreachable { timed_out });
            assert!(state.is_bad());
            assert_eq!(state.slug(), "unreachable");
            assert_eq!(state.version_label(), "Unknown");
            assert_eq!(state.commit(), None);
        }
    }

    #[test]
    fn classify_health_rejects_unexpected_status_or_unreadable_body() {
        for (status, body) in [
            (200, "<!doctype html><title>Permesi</title>"),
            (200, "{}"),
            (200, r#"{"version":"0.7.3","commit":"","status":"ok"}"#),
            (200, r#"{"commit":"abc","status":"unavailable"}"#),
            (200, r#"{"commit":"abc","status":"degraded"}"#),
            (503, "<html>503 Service Unavailable</html>"),
            (503, r#"{"error":{"code":"unavailable"}}"#),
            (503, r#"{"commit":"abc","status":"ok"}"#),
            (404, "Not Found"),
            (500, r#"{"commit":"abc","status":"ok"}"#),
        ] {
            let state = classify_health(&answered(status, body));
            assert_eq!(
                state,
                HealthState::Unrecognized {
                    status: Some(status),
                },
                "{status}: {body}"
            );
            assert!(state.is_bad());
        }
    }

    #[test]
    fn classify_keyset_parses_valid_v4_public_keyset() {
        let body = r#"{
            "version": "v4",
            "purpose": "public",
            "active_kid": "k4.pid.active",
            "keys": [
                {"kid": "k4.pid.active", "paserk": "k4.public.key1"},
                {"kid": "k4.pid.retired"}
            ]
        }"#;
        let state = classify_keyset(&answered(200, body));
        assert_eq!(
            state,
            KeysetState::Loaded(PaserkKeyset {
                active_kid: "k4.pid.active".to_owned(),
                keys: vec![
                    PublicSigningKey {
                        kid: "k4.pid.active".to_owned(),
                        paserk: Some("k4.public.key1".to_owned()),
                    },
                    PublicSigningKey {
                        kid: "k4.pid.retired".to_owned(),
                        paserk: None,
                    },
                ],
            })
        );
    }

    #[test]
    fn classify_keyset_handles_rate_limits_errors_and_malformed_payloads() {
        let throttled = classify_keyset(&ProbeOutcome::Answered {
            status: 429,
            retry_after_seconds: Some(15),
            body: r#"{"error":{"code":"rate_limited","message":"Too many requests"}}"#.to_owned(),
        });
        assert_eq!(
            throttled,
            KeysetState::RateLimited {
                retry_after_seconds: Some(15),
            }
        );

        assert_eq!(
            classify_keyset(&ProbeOutcome::Unreachable { timed_out: true }),
            KeysetState::Unreachable { timed_out: true }
        );
        assert_eq!(
            classify_keyset(&answered(503, "{}")),
            KeysetState::HttpError { status: 503 }
        );

        for invalid in [
            "<!doctype html>",
            "{}",
            r#"{"version":"v3","purpose":"public","active_kid":"k4.pid.a","keys":[{"kid":"k4.pid.a"}]}"#,
            r#"{"version":"v4","purpose":"local","active_kid":"k4.pid.a","keys":[{"kid":"k4.pid.a"}]}"#,
            r#"{"version":"v4","purpose":"public","active_kid":"","keys":[{"kid":"k4.pid.a"}]}"#,
            r#"{"version":"v4","purpose":"public","active_kid":"k4.pid.a","keys":[]}"#,
            r#"{"version":"v4","purpose":"public","active_kid":"k4.pid.other","keys":[{"kid":"k4.pid.a"}]}"#,
        ] {
            assert_eq!(
                classify_keyset(&answered(200, invalid)),
                KeysetState::Unrecognized,
                "{invalid}"
            );
        }
    }

    #[test]
    fn check_key_alignment_warns_only_when_permesi_reports_disjoint_keys() {
        let loaded = KeysetState::Loaded(PaserkKeyset {
            active_kid: "k4.pid.current".to_owned(),
            keys: vec![PublicSigningKey {
                kid: "k4.pid.current".to_owned(),
                paserk: Some("k4.public.abc".to_owned()),
            }],
        });

        assert_eq!(check_key_alignment(&loaded, None), KeyAlignment::Unknown);

        let matching = vec!["k4.pid.older".to_owned(), "k4.pid.current".to_owned()];
        assert_eq!(
            check_key_alignment(&loaded, Some(&matching)),
            KeyAlignment::Accepted
        );

        let stale = vec!["k4.pid.older".to_owned()];
        assert_eq!(
            check_key_alignment(&loaded, Some(&stale)),
            KeyAlignment::Mismatch {
                active_kid: "k4.pid.current".to_owned(),
                accepted_key_ids: vec!["k4.pid.older".to_owned()],
            }
        );

        let empty: Vec<String> = Vec::new();
        assert_eq!(
            check_key_alignment(&loaded, Some(&empty)),
            KeyAlignment::Mismatch {
                active_kid: "k4.pid.current".to_owned(),
                accepted_key_ids: Vec::new(),
            }
        );

        for unsettled in [
            KeysetState::Checking,
            KeysetState::RateLimited {
                retry_after_seconds: Some(1),
            },
            KeysetState::Unreachable { timed_out: false },
            KeysetState::HttpError { status: 500 },
            KeysetState::Unrecognized,
        ] {
            assert_eq!(
                check_key_alignment(&unsettled, Some(&stale)),
                KeyAlignment::Unknown
            );
            assert_eq!(
                check_key_alignment(&unsettled, Some(&empty)),
                KeyAlignment::Mismatch {
                    active_kid: String::new(),
                    accepted_key_ids: Vec::new(),
                }
            );
        }
    }

    #[test]
    fn paserk_url_normalizes_trailing_slash_and_rejects_unsafe_schemes_or_credentials() {
        assert_eq!(
            paserk_url(" https://genesis.permesi.dev/ "),
            Some("https://genesis.permesi.dev/paserk.json".to_owned())
        );
        assert_eq!(
            paserk_url("http://127.0.0.1:8081"),
            Some("http://127.0.0.1:8081/paserk.json".to_owned())
        );
        assert_eq!(
            safe_origin("HTTPS://genesis.example.test///"),
            Some("HTTPS://genesis.example.test".to_owned())
        );

        for unsafe_input in [
            "",
            "   ",
            "/relative",
            "javascript:alert(1)",
            "data:text/html,hello",
            "https://",
            "http:///paserk.json",
            "https://operator:secret@genesis.example.test",
            "https://genesis.example.test/with space",
            "https://genesis.example.test?query",
            "https://genesis.example.test/#fragment",
        ] {
            assert_eq!(safe_origin(unsafe_input), None, "{unsafe_input}");
            assert_eq!(paserk_url(unsafe_input), None, "{unsafe_input}");
        }
    }
}
