//! Solves the puzzle that the server may ask for instead of a widget, see `HumanCheck`.
//!
//! The server names the puzzle, its parts and how many zero bits each needs. For every part this
//! looks for a number such that SHA-256 over the text of the puzzle, the part and the number starts
//! with that many. A solution shows that computing time was spent and nothing else, so nothing about
//! the visitor or the browser goes into it.
//!
//! The caller asks for a limited number of tries at a time and lets the page work in between.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

/// More than any server asks for. A page that would compute for hours says so instead.
const MOST_PARTS: u8 = 32;
const MOST_BITS: u8 = 22;
const LONGEST: usize = 256;

/// A search that stops after any number of tries and goes on from there.
pub(crate) struct Solver {
    puzzle: String,
    /// Holds the text of the puzzle, so a try hashes only what differs.
    started: Sha256,
    parts: u8,
    bits: u32,
    part: u8,
    number: u64,
    numbers: Vec<u8>,
}

impl Solver {
    /// Nothing when the puzzle is not one that this page can solve in reasonable time.
    pub(crate) fn new(puzzle: String, parts: u8, bits: u8) -> Option<Self> {
        if puzzle.is_empty()
            || puzzle.len() > LONGEST
            || !(1..=MOST_PARTS).contains(&parts)
            || bits > MOST_BITS
        {
            return None;
        }
        Some(Self {
            started: Sha256::new_with_prefix(&puzzle),
            puzzle,
            parts,
            bits: bits.into(),
            part: 0,
            number: 0,
            numbers: Vec::new(),
        })
    }

    /// Parts solved so far.
    pub(crate) const fn done(&self) -> u8 {
        self.part
    }

    /// Makes up to `tries` tries and returns the token once every part is solved.
    pub(crate) fn work(&mut self, tries: u32) -> Option<String> {
        for _ in 0..tries {
            if self.part == self.parts {
                break;
            }
            let number = self.number.to_be_bytes();
            if zeros(&self.started, self.part, number) >= self.bits {
                self.numbers.extend(number);
                self.part += 1;
                self.number = 0;
            } else {
                self.number += 1;
            }
        }
        (self.part == self.parts)
            .then(|| format!("{}.{}", self.puzzle, URL_SAFE_NO_PAD.encode(&self.numbers)))
    }
}

/// How many zero bits the hash of one try starts with.
fn zeros(started: &Sha256, part: u8, number: [u8; 8]) -> u32 {
    let hash: [u8; 32] = started
        .clone()
        .chain_update([part])
        .chain_update(number)
        .finalize()
        .into();
    hash.first_chunk()
        .map_or(0, |first| u128::from_be_bytes(*first).leading_zeros())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The server has the same test, so both count the same bits.
    #[test]
    fn puzzle_hashes_as_the_server_does() {
        let started = Sha256::new_with_prefix("puzzle");
        assert_eq!(zeros(&started, 3, 0x2421_u64.to_be_bytes()), 15);
    }

    #[test]
    fn puzzle_gives_the_same_token_however_often_it_stops() -> Result<(), &'static str> {
        let solver = || Solver::new("puzzle".to_owned(), 4, 6).ok_or("a puzzle");
        let whole = solver()?.work(u32::MAX).ok_or("solved")?;
        let mut slowly = solver()?;
        let mut before = 0;
        let token = loop {
            if let Some(token) = slowly.work(1) {
                break token;
            }
            assert!(slowly.done() >= before && slowly.done() < 4);
            before = slowly.done();
        };
        assert_eq!(token, whole);

        let numbers = token
            .strip_prefix("puzzle.")
            .ok_or("the puzzle comes first")?;
        let numbers = URL_SAFE_NO_PAD.decode(numbers).map_err(|_| "base64url")?;
        assert_eq!(numbers.len(), 32);
        let started = Sha256::new_with_prefix("puzzle");
        for (part, number) in (0..).zip(numbers.as_chunks::<8>().0) {
            assert!(zeros(&started, part, *number) >= 6);
        }
        Ok(())
    }

    #[test]
    fn puzzle_that_would_take_for_ever_is_not_started() {
        let known = |text: &str, parts, bits| Solver::new(text.to_owned(), parts, bits).is_some();
        assert!(known("puzzle", 16, 20));
        assert!(!known("puzzle", 16, 40));
        assert!(!known("puzzle", 0, 20));
        assert!(!known("puzzle", 200, 20));
        assert!(!known("", 16, 20));
        assert!(!known(&"x".repeat(257), 16, 20));
    }
}
