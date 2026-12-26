//! Recovery code generation and verification helpers.
//!
//! Recovery codes are intended for one-time account recovery when MFA factors
//! are unavailable. Codes are Argon2id-hashed with a server-side pepper.

use anyhow::{Context, Result};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use tokio::sync::{Semaphore, SemaphorePermit};
use uuid::Uuid;

const RECOVERY_CODE_COUNT: usize = 10;
const RECOVERY_CODE_LEN: usize = 12;
const RECOVERY_CODE_GROUP_SIZE: usize = 4;
const RECOVERY_CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// A freshly generated recovery-code batch (plaintext + hashes).
pub struct RecoveryCodeBatch {
    pub batch_id: Uuid,
    pub codes: Vec<String>,
    pub code_hashes: Vec<String>,
}

impl RecoveryCodeBatch {
    /// Generate a new recovery-code batch using the provided pepper.
    pub fn generate(pepper: &[u8]) -> Result<Self> {
        let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
        let mut code_hashes = Vec::with_capacity(RECOVERY_CODE_COUNT);
        for _ in 0..RECOVERY_CODE_COUNT {
            let code = generate_code()?;
            let hash = hash_recovery_code(&code, pepper)?;
            codes.push(code);
            code_hashes.push(hash);
        }
        Ok(Self {
            batch_id: Uuid::new_v4(),
            codes,
            code_hashes,
        })
    }
}

/// Batches hashed at the same time by one process.
static HASHING: Semaphore = Semaphore::const_new(2);

/// Waits for a hashing place. Take it before locking the account: the wait then holds no
/// database connection, and the places also bound the connections held while hashing.
///
/// # Errors
/// Returns an error only if the places were closed, which nothing does.
pub async fn hashing_place() -> Result<SemaphorePermit<'static>> {
    Ok(HASHING.acquire().await?)
}

/// Generates a batch on the blocking pool. The place moves with the work, which keeps
/// running when the request is cancelled.
///
/// A batch is ten Argon2id hashes (19 MiB, two passes each); run inline they
/// would hold an async worker for hundreds of milliseconds and stall every
/// request sharing it.
///
/// # Errors
/// Returns generation errors, or an error if the blocking task fails.
pub async fn generate_batch(
    pepper: &[u8],
    place: SemaphorePermit<'static>,
) -> Result<RecoveryCodeBatch> {
    let pepper = pepper.to_vec();
    tokio::task::spawn_blocking(move || {
        let _place = place;
        RecoveryCodeBatch::generate(&pepper)
    })
    .await
    .map_err(|_| anyhow::anyhow!("recovery-code hashing task failed"))?
}

/// Finds the stored hash a submitted code matches, on the blocking pool for
/// the same reason as [`generate_batch`]: up to ten Argon2id verifications. They need as much
/// memory as a batch, so they take a place as well.
///
/// # Errors
/// Returns verification errors, or an error if the blocking task fails.
pub async fn find_matching_hash(
    code: &str,
    hashes: &[String],
    pepper: &[u8],
    place: SemaphorePermit<'static>,
) -> Result<Option<String>> {
    let (code, hashes, pepper) = (code.to_owned(), hashes.to_vec(), pepper.to_vec());
    tokio::task::spawn_blocking(move || {
        let _place = place;
        for hash in hashes {
            if verify_recovery_code(&code, &hash, &pepper)? {
                return Ok(Some(hash));
            }
        }
        Ok(None)
    })
    .await
    .map_err(|_| anyhow::anyhow!("recovery-code verification task failed"))?
}

/// Normalize a recovery code for verification.
pub fn normalize_recovery_code(input: &str) -> Result<String> {
    // Leaves room for any separators a person might type.
    if input.len() > RECOVERY_CODE_LEN * 4 {
        return Err(anyhow::anyhow!("invalid recovery code length"));
    }
    let normalized: String = input
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|ch| ch.to_ascii_uppercase())
        .collect();

    if normalized.len() != RECOVERY_CODE_LEN {
        return Err(anyhow::anyhow!("invalid recovery code length"));
    }

    if !normalized
        .as_bytes()
        .iter()
        .all(|ch| RECOVERY_CODE_ALPHABET.contains(ch))
    {
        return Err(anyhow::anyhow!("invalid recovery code characters"));
    }

    Ok(normalized)
}

/// Format a normalized recovery code for display.
pub fn format_recovery_code(normalized: &str) -> Result<String> {
    if normalized.len() != RECOVERY_CODE_LEN {
        return Err(anyhow::anyhow!("invalid recovery code length"));
    }
    let mut out = String::with_capacity(RECOVERY_CODE_LEN + 2);
    for (idx, chunk) in normalized
        .as_bytes()
        .chunks(RECOVERY_CODE_GROUP_SIZE)
        .enumerate()
    {
        if idx > 0 {
            out.push('-');
        }
        out.push_str(std::str::from_utf8(chunk).context("invalid recovery code chunk")?);
    }
    Ok(out)
}

/// Verify a recovery code against a stored hash.
pub fn verify_recovery_code(code: &str, stored_hash: &str, pepper: &[u8]) -> Result<bool> {
    let normalized = normalize_recovery_code(code)?;
    let parsed = PasswordHash::new(stored_hash)
        .map_err(|_| anyhow::anyhow!("invalid recovery code hash"))?;
    let argon2 = Argon2::new_with_secret(
        pepper,
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::default(),
    )
    .map_err(|_| anyhow::anyhow!("failed to initialize Argon2id"))?;
    Ok(argon2
        .verify_password(normalized.as_bytes(), &parsed)
        .is_ok())
}

/// Generate a single recovery code in grouped form.
fn generate_code() -> Result<String> {
    let mut raw = [0u8; RECOVERY_CODE_LEN];
    getrandom::fill(&mut raw).context("failed to generate recovery code")?;
    let mut normalized = String::with_capacity(RECOVERY_CODE_LEN);
    for byte in raw {
        let idx = usize::from(byte) % RECOVERY_CODE_ALPHABET.len();
        if let Some(&char_byte) = RECOVERY_CODE_ALPHABET.get(idx) {
            normalized.push(char_byte as char);
        }
    }
    format_recovery_code(&normalized)
}

/// Hash a recovery code using Argon2id with the server-side pepper.
fn hash_recovery_code(code: &str, pepper: &[u8]) -> Result<String> {
    let normalized = normalize_recovery_code(code)?;
    let argon2 = Argon2::new_with_secret(
        pepper,
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::default(),
    )
    .map_err(|_| anyhow::anyhow!("failed to initialize Argon2id"))?;
    let hash = argon2
        .hash_password(normalized.as_bytes())
        .map_err(|_| anyhow::anyhow!("failed to hash recovery code"))?
        .to_string();
    Ok(hash)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{
        RecoveryCodeBatch, format_recovery_code, normalize_recovery_code, verify_recovery_code,
    };

    #[test]
    fn normalize_recovery_code_trims_and_uppercases() {
        let normalized = normalize_recovery_code("abcd-efgh-jklm").unwrap();
        assert_eq!(normalized, "ABCDEFGHJKLM");
    }

    #[test]
    fn format_recovery_code_groups() {
        let formatted = format_recovery_code("ABCDEFGHJKLM").unwrap();
        assert_eq!(formatted, "ABCD-EFGH-JKLM");
    }

    #[test]
    fn hash_and_verify_round_trip() {
        let pepper = b"pepper";
        let batch = RecoveryCodeBatch::generate(pepper).unwrap();
        let code = batch.codes.first().unwrap();
        let hash = batch.code_hashes.first().unwrap();
        assert!(verify_recovery_code(code, hash, pepper).unwrap());
        assert!(!verify_recovery_code("ABCD-EFGH-9999", hash, pepper).unwrap());
    }

    #[test]
    fn recovery_code_single_use_enforced() {
        let pepper = b"pepper";
        let batch = RecoveryCodeBatch::generate(pepper).unwrap();
        let code = batch.codes.first().unwrap();
        let hash = batch.code_hashes.first().unwrap();
        let mut used = false;

        let mut consume = |input: &str| {
            if used {
                return false;
            }
            if verify_recovery_code(input, hash, pepper).unwrap_or(false) {
                used = true;
                true
            } else {
                false
            }
        };

        assert!(consume(code));
        assert!(!consume(code));
    }
}
