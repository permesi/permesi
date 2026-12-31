//! Proof-of-work as the provider of the human check: the browser solves a small puzzle, and no
//! other service takes part.
//!
//! ## Flow Overview
//! 1. A refused request gets a [`Puzzle`]: an ID, when it expires, how hard it is, and a tag that
//!    also covers the form. Every replica can check the tag, so nothing is stored for it.
//! 2. The browser looks for one number for each of the [`PARTS`] whose hash with the puzzle starts
//!    with enough zero bits, and sends the form again with all of them.
//! 3. The tag, the time and the hashes are checked first, which costs a few microseconds. Only a
//!    correct solution reaches the database, where the ID of the puzzle is spent.
//!
//! The hash is SHA-256. One that needs memory would slow down graphics cards more, but a wrong
//! solution would then cost this server as much as a try costs its sender. Many small parts take
//! more even time than one large one, and the page can show how far it is.
//!
//! Security boundary: a solution shows that computing time was spent, not that a person is there.
//! It counts once, on whichever replica, and only for the form and the difficulty in its puzzle.

use super::{Refused, now};
use crate::api::handlers::auth::{AuthState, OpaqueState, registration::bounded, zero_token};
use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tracing::error;
use uuid::Uuid;

/// Numbers a solution consists of. A power of two: it takes four bits off the total difficulty.
pub(super) const PARTS: u8 = 16;
/// How long somebody may take, also on a slow phone with the hardest puzzle.
const LIFETIME_SECONDS: u64 = 10 * 60;
/// Expiry, ID and zero bits of each part.
const SIGNED: usize = 8 + 16 + 1;
const TAG: usize = 32;
const NUMBERS: usize = PARTS as usize * 8;

pub(super) struct ProofOfWork {
    /// Zero bits that each part needs.
    bits: u8,
    pool: PgPool,
}

impl ProofOfWork {
    /// `difficulty` is the binary logarithm of the hashes that a whole solution takes on average.
    pub(super) const fn new(difficulty: u8, pool: PgPool) -> Self {
        Self {
            bits: difficulty.saturating_sub(4),
            pool,
        }
    }

    pub(super) const fn bits(&self) -> u8 {
        self.bits
    }

    /// A new puzzle for one form. Its text is what the browser hashes and sends back.
    pub(super) fn puzzle(&self, opaque: &OpaqueState, action: &str) -> Result<String> {
        let expires = now()
            .context("system clock")?
            .saturating_add(LIFETIME_SECONDS);
        self.puzzle_until(opaque, action, expires)
    }

    fn puzzle_until(&self, opaque: &OpaqueState, action: &str, expires: u64) -> Result<String> {
        let id = Uuid::new_v4();
        let mut signed = [0; SIGNED];
        let parts = [
            expires.to_be_bytes().as_slice(),
            id.as_bytes(),
            &[self.bits],
        ]
        .concat();
        signed.copy_from_slice(&parts);
        let tag = opaque.puzzle_tag(&signed, action)?;
        Ok(URL_SAFE_NO_PAD.encode([signed.as_slice(), &tag].concat()))
    }

    /// Accepts a solution once, and none while the database cannot tell. Nothing about it is logged.
    pub(super) async fn verify(
        &self,
        auth: &AuthState,
        token: &str,
        action: &str,
    ) -> Result<(), Refused> {
        let now = now().ok_or(Refused::Unavailable)?;
        let (id, expires) = check(auth.opaque(), token, action, now).ok_or(Refused::Failed)?;
        let spent = bounded(auth.config().opaque_exchange_timeout_ms(), async {
            Ok(zero_token::spend(&self.pool, id, expires).await?)
        })
        .await
        .map_err(|_| {
            error!("Could not record a solved puzzle");
            Refused::Unavailable
        })?;
        if spent { Ok(()) } else { Err(Refused::Failed) }
    }
}

/// The ID and expiry of the puzzle that `token` solves, or nothing. The cheap checks come first.
fn check(opaque: &OpaqueState, token: &str, action: &str, now: u64) -> Option<(Uuid, i64)> {
    let (puzzle, numbers) = token.split_once('.')?;
    let mut bytes = [0; SIGNED + TAG];
    let mut solution = [0; NUMBERS];
    if URL_SAFE_NO_PAD.decode_slice(puzzle, &mut bytes) != Ok(SIGNED + TAG)
        || URL_SAFE_NO_PAD.decode_slice(numbers, &mut solution) != Ok(NUMBERS)
    {
        return None;
    }
    let (signed, tag) = bytes.split_first_chunk::<SIGNED>()?;
    if !opaque.accepts_puzzle_tag(signed, action, tag) {
        return None;
    }
    let (expires, rest) = signed.split_first_chunk::<8>()?;
    let (id, bits) = rest.split_first_chunk::<16>()?;
    let expires = u64::from_be_bytes(*expires);
    if expires <= now {
        return None;
    }
    let bits = u32::from(*bits.first()?);
    let (numbers, _) = solution.as_chunks::<8>();
    let solved = (0..PARTS)
        .zip(numbers)
        .all(|(part, number)| zeros(puzzle, part, *number) >= bits);
    if !solved {
        return None;
    }
    Some((Uuid::from_bytes(*id), i64::try_from(expires).ok()?))
}

/// How many zero bits the hash of one try starts with.
fn zeros(puzzle: &str, part: u8, number: [u8; 8]) -> u32 {
    let hash: [u8; 32] = Sha256::new()
        .chain_update(puzzle)
        .chain_update([part])
        .chain_update(number)
        .finalize()
        .into();
    hash.first_chunk()
        .map_or(0, |first| u128::from_be_bytes(*first).leading_zeros())
}

/// Solves a puzzle as the browser does.
#[cfg(test)]
pub(crate) fn solve(puzzle: &str, parts: u8, bits: u32) -> Option<String> {
    let mut numbers = Vec::new();
    for part in 0..parts {
        let number = (0..u64::MAX).find(|n| zeros(puzzle, part, n.to_be_bytes()) >= bits)?;
        numbers.extend(number.to_be_bytes());
    }
    Some(format!("{puzzle}.{}", URL_SAFE_NO_PAD.encode(numbers)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn opaque(seed: u8) -> OpaqueState {
        OpaqueState::from_seed(
            [seed; 32],
            "id.test".to_owned(),
            Duration::from_secs(30),
            10,
        )
    }

    fn easy() -> Result<ProofOfWork> {
        // Never connected: these tests stop before the database.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")?;
        Ok(ProofOfWork::new(8, pool))
    }

    #[tokio::test]
    async fn proof_of_work_counts_only_for_its_form_key_time_and_difficulty() -> Result<()> {
        let (ours, theirs) = (opaque(1), opaque(2));
        let work = easy()?;
        assert_eq!(work.bits(), 4);
        let puzzle = work.puzzle_until(&ours, "signup", 1_000)?;
        let token = solve(&puzzle, PARTS, 4).context("a solution")?;
        assert_eq!(
            check(&ours, &token, "signup", 999).map(|(_, end)| end),
            Some(1_000)
        );
        assert_eq!(check(&ours, &token, "reset", 999), None, "another form");
        assert_eq!(
            check(&theirs, &token, "signup", 999),
            None,
            "another installation"
        );
        assert_eq!(check(&ours, &token, "signup", 1_000), None, "too late");

        // An easier puzzle than the server asked for needs a tag that only the server can make.
        let mut changed = URL_SAFE_NO_PAD.decode(&puzzle)?;
        for (index, value) in [(SIGNED - 1, 0), (0, 0xff), (10, 0)] {
            let before = changed.get(index).copied().context("a byte")?;
            *changed.get_mut(index).context("a byte")? = value;
            let easier = solve(&URL_SAFE_NO_PAD.encode(&changed), PARTS, 4).context("solved")?;
            assert_eq!(check(&ours, &easier, "signup", 999), None);
            *changed.get_mut(index).context("a byte")? = before;
        }
        Ok(())
    }

    /// The browser's code has the same test, so both count the same bits.
    #[test]
    fn proof_of_work_hashes_as_the_browser_does() {
        assert_eq!(zeros("puzzle", 3, 0x2421_u64.to_be_bytes()), 15);
    }

    #[tokio::test]
    async fn proof_of_work_refuses_incomplete_and_malformed_solutions() -> Result<()> {
        let ours = opaque(1);
        let puzzle = easy()?.puzzle_until(&ours, "signup", 1_000)?;
        let good = solve(&puzzle, PARTS, 4).context("a solution")?;
        let one_missing = solve(&puzzle, PARTS - 1, 4).context("a solution")?;
        let swapped = solve(&puzzle, PARTS, 0).context("no work")?;
        for token in [
            String::new(),
            ".".to_owned(),
            puzzle.clone(),
            format!("{puzzle}."),
            format!("{good}A"),
            format!("{good}.{good}"),
            one_missing,
            swapped,
            "é".repeat(4_000),
        ] {
            assert_eq!(check(&ours, &token, "signup", 999), None);
        }
        Ok(())
    }
}
