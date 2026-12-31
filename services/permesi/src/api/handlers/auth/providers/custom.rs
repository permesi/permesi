//! Identifiers of servers that operators add themselves, beside the built-in [`super::catalog`].
//!
//! Such an identifier has a prefix that no built-in provider may use, so a later one can never
//! collide with it. It is part of the return address registered at the server and of stored rows,
//! and therefore never changes.
//!
//! Security boundary: a well-formed identifier says nothing about whether the server exists. Only its
//! row in `identity_providers` does, and everything about the server comes from there. People can't
//! use one yet: [`super::Provider::find`] knows the catalog only, and
//! [`super::Provider::open_to_people`] keeps the stored ones out of every list.

/// Starts the identifier of every server that is not built in.
pub(super) const PREFIX: &str = "oidc_";
/// Matches the database constraint.
const MAX_BYTES: usize = 32;
const NAME_BYTES: std::ops::RangeInclusive<usize> = 2..=MAX_BYTES - PREFIX.len();

/// A checked identifier, small enough to be copied like a built-in provider.
#[derive(Clone, Copy)]
pub(super) struct CustomId {
    /// Filled up with zeros, which no identifier contains.
    bytes: [u8; MAX_BYTES],
}

impl CustomId {
    /// Accepts the prefix and 2 to 27 lowercase letters, digits or `_`. It checks the form only.
    pub(super) fn parse(id: &str) -> Option<Self> {
        let name = id.strip_prefix(PREFIX)?;
        let plain = name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
        if !plain || !NAME_BYTES.contains(&name.len()) {
            return None;
        }
        let mut bytes = [0; MAX_BYTES];
        bytes.get_mut(..id.len())?.copy_from_slice(id.as_bytes());
        Some(Self { bytes })
    }

    pub(super) fn as_str(&self) -> &str {
        // Always ASCII. An empty one would match no row.
        std::str::from_utf8(&self.bytes)
            .unwrap_or_default()
            .trim_end_matches('\0')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_id_has_the_prefix_and_a_plain_name() {
        let longest = format!("{PREFIX}{}", "a".repeat(27));
        for id in ["oidc_ab", "oidc_7_", "oidc_acme_2", &longest] {
            assert_eq!(
                CustomId::parse(id).as_ref().map(CustomId::as_str),
                Some(id),
                "{id}"
            );
        }
        let too_long = format!("{longest}a");
        for id in [
            "",
            "oidc",
            "oidc_",
            "oidc_a",
            "oidcab",
            "google",
            "check",
            "OIDC_ab",
            "oidc_Ab",
            "oidc_a-b",
            "oidc_a.b",
            "oidc_a/b",
            "oidc_a b",
            "oidc_ab\0",
            "oidc_\0\0",
            "oidc_äb",
            " oidc_ab",
            "oidc_ab\n",
            &too_long,
        ] {
            assert!(CustomId::parse(id).is_none(), "{id:?}");
        }
    }
}
