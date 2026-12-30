//! Browser-side Genesis health, PASERK public keyset inspection, and live monitor rhythm.
//!
//! Re-exports pure state classification and scheduling helpers from [`permesi_web::genesis`]
//! alongside the unauthenticated browser probe client used on `/console/admin`.

pub(crate) mod client;
pub(crate) use permesi_web::genesis::{
    HealthState, KeyAlignment, KeysetState, PaserkKeyset, ProbeOutcome, PublicSigningKey,
    check_key_alignment, classify_health, classify_keyset, monitor, paserk_url, safe_origin,
};
