//! Checks SSH and `OpenPGP` public keys that people publish on their profile.
//!
//! Flow Overview:
//! 1. [`parse`] tells the two formats apart and refuses anything that looks like a private key.
//! 2. The key is decoded completely. What is published is written again from the decoded parts,
//!    so comments, `authorized_keys` options, pictures and unrelated packets never come through.
//! 3. An `OpenPGP` key keeps only names and subkeys that the key itself signed.
//!
//! Others import the result into login files and key rings, so the text a person pasted is never
//! passed on. A key proves nothing about who published it: nobody has to show that they own it.

use base64::{Engine as _, engine::general_purpose};
use pgp::{
    composed::{ArmorOptions, Deserializable as _, SignedPublicKey},
    ser::Serialize as _,
    types::{KeyDetails as _, PublicParams, Tag},
};
use sha2::{Digest as _, Sha256};

/// Longest key text accepted. A key of 32 KiB has dozens of signatures already.
pub const MAX_KEY_BYTES: usize = 32 * 1024;
/// Shortest RSA modulus published, in bits.
const MIN_RSA_BITS: usize = 2048;
/// Longest RSA modulus published, in bits; OpenSSH itself refuses longer ones.
const MAX_RSA_BITS: usize = 16_384;
/// Most names or subkeys of one `OpenPGP` key.
const MAX_PARTS: usize = 20;
/// Longest part of an `OpenPGP` name shown to its owner.
const MAX_IDENTITY_CHARS: usize = 200;

/// The two kinds of public key a profile can publish.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum KeyKind {
    Ssh,
    Gpg,
}

impl KeyKind {
    /// Name stored in the database.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Gpg => "gpg",
        }
    }

    /// End of the public address, after the profile's ID or username.
    #[must_use]
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Ssh => ".keys",
            Self::Gpg => ".gpg",
        }
    }
}

/// A checked public key in the exact form that is published.
#[derive(Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub kind: KeyKind,
    pub algorithm: String,
    pub fingerprint: String,
    /// One `authorized_keys` line without a comment, or one armored block.
    pub body: String,
    /// Names, usually with an e-mail address, that an `OpenPGP` key makes public.
    pub identities: Vec<String>,
}

/// Checks one pasted key.
///
/// # Errors
/// Returns a message for the owner when the text is no single acceptable public key. It never
/// repeats any of the text, which might be a private key.
pub fn parse(text: &str) -> Result<PublicKey, &'static str> {
    if text.len() > MAX_KEY_BYTES {
        return Err("That key is too long. At most 32 KiB can be published.");
    }
    if text.contains("PRIVATE KEY") {
        return Err(
            "That is a private key. Never share it, and replace it if you pasted it anywhere else. Add the public key instead.",
        );
    }
    let text = text.trim();
    if text.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
        parse_openpgp(text)
    } else {
        parse_ssh(text)
    }
}

const NOT_A_KEY: &str = "That is not a public key we can read. Paste one line that starts with ssh-ed25519, ecdsa-sha2-nistp256, ssh-rsa or similar, or an armored PGP public key block.";

fn parse_ssh(text: &str) -> Result<PublicKey, &'static str> {
    if text.lines().nth(1).is_some() {
        return Err("Add one SSH key at a time.");
    }
    let mut words = text.split_ascii_whitespace();
    let (Some(name), Some(encoded)) = (words.next(), words.next()) else {
        return Err(NOT_A_KEY);
    };
    if name == "ssh-dss" {
        return Err("DSA keys are not secure any more. Create an Ed25519 key.");
    }
    let blob = general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| NOT_A_KEY)?;
    let mut wire = Wire(&blob);
    if wire.string() != Some(name.as_bytes()) {
        return Err(NOT_A_KEY);
    }
    let complete = match name {
        "ssh-ed25519" => wire.sized(32),
        "sk-ssh-ed25519@openssh.com" => wire.sized(32).and_then(|()| wire.application()),
        "ecdsa-sha2-nistp256" => wire.point(b"nistp256", 65),
        "ecdsa-sha2-nistp384" => wire.point(b"nistp384", 97),
        "ecdsa-sha2-nistp521" => wire.point(b"nistp521", 133),
        "sk-ecdsa-sha2-nistp256@openssh.com" => wire
            .point(b"nistp256", 65)
            .and_then(|()| wire.application()),
        "ssh-rsa" => {
            wire.number().ok_or(NOT_A_KEY)?;
            let bits = wire.number().ok_or(NOT_A_KEY)?;
            if bits < MIN_RSA_BITS {
                return Err("RSA keys need at least 2048 bits. Create an Ed25519 key.");
            }
            (bits <= MAX_RSA_BITS).then_some(())
        }
        _ => None,
    };
    if complete.is_none() || !wire.0.is_empty() {
        return Err(NOT_A_KEY);
    }
    Ok(PublicKey {
        kind: KeyKind::Ssh,
        algorithm: name.to_owned(),
        fingerprint: format!(
            "SHA256:{}",
            general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(&blob))
        ),
        body: format!("{name} {}", general_purpose::STANDARD.encode(&blob)),
        identities: Vec::new(),
    })
}

/// Reads the length-prefixed fields of an SSH key (RFC 4251).
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn string(&mut self) -> Option<&'a [u8]> {
        let (length, rest) = self.0.split_first_chunk::<4>()?;
        let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
        let (field, rest) = rest.split_at_checked(length)?;
        self.0 = rest;
        Some(field)
    }

    fn sized(&mut self, length: usize) -> Option<()> {
        (self.string()?.len() == length).then_some(())
    }

    /// An uncompressed point on the named curve.
    fn point(&mut self, curve: &[u8], length: usize) -> Option<()> {
        let named = self.string()? == curve;
        let point = self.string()?;
        (named && point.len() == length && point.first() == Some(&4)).then_some(())
    }

    /// Application of a hardware key, for example `ssh:`.
    fn application(&mut self) -> Option<()> {
        let name = self.string()?;
        (!name.is_empty() && name.len() <= 255 && name.iter().all(u8::is_ascii_graphic))
            .then_some(())
    }

    /// A positive number in its shortest form; returns its length in bits.
    fn number(&mut self) -> Option<usize> {
        let field = self.string()?;
        let digits = match field {
            [0, next, ..] if next & 0x80 != 0 => field.get(1..)?,
            [first, ..] if (1..0x80).contains(first) => field,
            _ => return None,
        };
        let first = digits.first()?;
        Some(digits.len() * 8 - usize::try_from(first.leading_zeros()).ok()?)
    }
}

fn parse_openpgp(text: &str) -> Result<PublicKey, &'static str> {
    const UNREADABLE: &str = "That PGP public key cannot be read.";
    let (mut keys, _) = SignedPublicKey::from_string_many(text).map_err(|_| UNREADABLE)?;
    let mut key = keys.next().ok_or(UNREADABLE)?.map_err(|_| UNREADABLE)?;
    if keys.next().is_some() {
        return Err("Add one PGP key at a time, without anything after it.");
    }
    drop(keys);
    let algorithm = openpgp_algorithm(key.primary_key.public_params())?;
    if key.details.users.len() > MAX_PARTS || key.public_subkeys.len() > MAX_PARTS {
        return Err("That PGP key has too many names or subkeys. Export a smaller one.");
    }
    keep_own_parts(&mut key);
    if key.details.users.is_empty() && key.details.direct_signatures.is_empty() {
        return Err("That PGP key has no name signed by the key itself.");
    }
    let body = key
        .to_armored_string(ArmorOptions::default())
        .map_err(|_| UNREADABLE)?;
    Ok(PublicKey {
        kind: KeyKind::Gpg,
        algorithm: algorithm.to_owned(),
        fingerprint: key.primary_key.fingerprint().to_string().to_uppercase(),
        body: body.trim_end().to_owned(),
        identities: key
            .details
            .users
            .iter()
            .map(|user| shown_identity(user.id.id()))
            .collect(),
    })
}

/// Names the algorithm, and refuses what nobody should rely on any more.
fn openpgp_algorithm(params: &PublicParams) -> Result<&'static str, &'static str> {
    match params {
        PublicParams::RSA(rsa) => {
            // The serialized form starts with the length of the modulus in bits.
            let bits = rsa
                .to_bytes()
                .ok()
                .and_then(|bytes| bytes.first_chunk::<2>().copied())
                .map_or(0, u16::from_be_bytes);
            if usize::from(bits) < MIN_RSA_BITS {
                return Err("RSA keys need at least 2048 bits.");
            }
            Ok("RSA")
        }
        PublicParams::ECDSA(_) => Ok("ECDSA"),
        PublicParams::EdDSALegacy(_) | PublicParams::Ed25519(_) => Ok("Ed25519"),
        PublicParams::Ed448(_) => Ok("Ed448"),
        _ => Err("That kind of PGP key cannot be published. Create an Ed25519 or RSA key."),
    }
}

/// Drops pictures, signatures by other people and everything the key did not sign itself.
/// Anyone can attach those to a copy of a key.
fn keep_own_parts(key: &mut SignedPublicKey) {
    let primary = &key.primary_key;
    key.details.user_attributes.clear();
    key.details
        .revocation_signatures
        .retain(|signature| signature.verify_key(primary).is_ok());
    key.details
        .direct_signatures
        .retain(|signature| signature.verify_key(primary).is_ok());
    for user in &mut key.details.users {
        let id = &user.id;
        user.signatures.retain(|signature| {
            signature
                .verify_certification(primary, Tag::UserId, id)
                .is_ok()
        });
    }
    key.details.users.retain(|user| !user.signatures.is_empty());
    key.public_subkeys
        .retain(|subkey| subkey.verify_bindings(primary).is_ok());
}

/// A name for the owner's screen; the published key keeps the original bytes.
fn shown_identity(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_IDENTITY_CHARS)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Result, anyhow};
    use pgp::packet::SignatureType;

    macro_rules! sample {
        ($name:literal) => {
            include_str!(concat!("test_keys/", $name))
        };
    }

    fn accepted(text: &str) -> Result<PublicKey> {
        parse(text).map_err(|message| anyhow!(message))
    }

    #[test]
    fn ssh_keys_are_published_without_comment_or_options() -> Result<()> {
        for (text, algorithm) in [
            (sample!("ed25519.pub"), "ssh-ed25519"),
            (sample!("ecdsa256.pub"), "ecdsa-sha2-nistp256"),
            (sample!("ecdsa384.pub"), "ecdsa-sha2-nistp384"),
            (sample!("ecdsa521.pub"), "ecdsa-sha2-nistp521"),
            (sample!("rsa2048.pub"), "ssh-rsa"),
        ] {
            assert!(text.contains("alice@laptop"));
            let key = accepted(text)?;
            assert_eq!(
                (key.kind, key.algorithm.as_str()),
                (KeyKind::Ssh, algorithm)
            );
            let without_comment = text
                .trim()
                .strip_suffix(" alice@laptop")
                .ok_or_else(|| anyhow!("no comment"))?;
            assert_eq!(key.body, without_comment);
            assert_eq!(key.identities, Vec::<String>::new());
        }
        // What `ssh-keygen -lf` prints for the same file.
        assert_eq!(
            accepted(sample!("ed25519.pub"))?.fingerprint,
            sample!("ed25519.fingerprint").trim()
        );
        Ok(())
    }

    #[test]
    fn hardware_ssh_keys_need_an_application() -> Result<()> {
        let field = |bytes: &[u8]| -> Result<Vec<u8>> {
            let mut out = u32::try_from(bytes.len())?.to_be_bytes().to_vec();
            out.extend_from_slice(bytes);
            Ok(out)
        };
        let name = "sk-ssh-ed25519@openssh.com";
        let line = |application: &[u8]| -> Result<String> {
            let blob = [
                field(name.as_bytes())?,
                field(&[7; 32])?,
                field(application)?,
            ]
            .concat();
            Ok(format!("{name} {}", general_purpose::STANDARD.encode(blob)))
        };
        let good = line(b"ssh:")?;
        assert_eq!(accepted(&good)?.body, good);
        for bad in [&b""[..], b"ssh:\nssh-rsa AAAA", &[b'a'; 256]] {
            assert!(parse(&line(bad)?).is_err());
        }
        Ok(())
    }

    #[test]
    fn anything_but_one_plain_ssh_public_key_is_refused() -> Result<()> {
        let good = sample!("ed25519.pub").trim();
        let encoded = good
            .split(' ')
            .nth(1)
            .ok_or_else(|| anyhow!("no key data"))?;
        let blob = general_purpose::STANDARD.decode(encoded)?;
        let mut longer = blob.clone();
        longer.push(0);
        let shorter = blob.split_last().ok_or_else(|| anyhow!("empty"))?.1;
        for bad in [
            String::new(),
            "ssh-ed25519".to_owned(),
            "hello world".to_owned(),
            // An option would run a command on every server that imports the line.
            format!("command=\"/bin/sh\" {good}"),
            format!("{good}\n{good}"),
            format!("{good}\nssh-rsa AAAA"),
            // The outer name must be the one inside.
            format!("ssh-rsa {encoded}"),
            format!("ssh-ed25519 {}", general_purpose::STANDARD.encode(longer)),
            format!("ssh-ed25519 {}", general_purpose::STANDARD.encode(shorter)),
            format!("ssh-ed25519-cert-v01@openssh.com {encoded}"),
            format!("ssh-dss {encoded}"),
            sample!("rsa1024.pub").to_owned(),
            format!("{good} {}", "a".repeat(MAX_KEY_BYTES)),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
        Ok(())
    }

    #[test]
    fn private_keys_are_refused_without_repeating_them() {
        for name in ["OPENSSH", "RSA", "EC", "PGP"] {
            let text = format!("-----BEGIN {name} PRIVATE KEY-----\nc2VjcmV0\n");
            let message = parse(&text).err().unwrap_or_default();
            assert!(message.contains("private key"), "{name}: {message}");
            assert!(!message.contains("c2VjcmV0"));
        }
    }

    #[test]
    fn openpgp_key_loses_its_picture_and_signatures_by_others() -> Result<()> {
        let text = sample!("alice_with_picture.asc");
        let (before, _) = SignedPublicKey::from_string(text)?;
        assert_eq!(before.details.user_attributes.len(), 1);
        assert_eq!(
            before
                .details
                .users
                .iter()
                .map(|u| u.signatures.len())
                .sum::<usize>(),
            2
        );

        let key = accepted(text)?;
        assert_eq!(
            (key.kind, key.algorithm.as_str()),
            (KeyKind::Gpg, "Ed25519")
        );
        assert_eq!(key.fingerprint, sample!("alice.fingerprint").trim());
        assert_eq!(key.identities, ["Alice Example <alice@example.com>"]);
        let (after, _) = SignedPublicKey::from_string(&key.body)?;
        assert_eq!(after.details.user_attributes.len(), 0);
        assert_eq!(
            after
                .details
                .users
                .iter()
                .map(|u| u.signatures.len())
                .sum::<usize>(),
            1
        );
        assert_eq!(after.public_subkeys.len(), 2);
        after.verify_bindings()?;
        // Cleaning a clean key changes nothing.
        assert_eq!(accepted(&key.body)?, key);
        Ok(())
    }

    #[test]
    fn openpgp_names_and_subkeys_must_be_signed_by_the_key() -> Result<()> {
        let (alice, _) = SignedPublicKey::from_string(sample!("alice_with_picture.asc"))?;
        let (bob, _) = SignedPublicKey::from_string(sample!("bob.asc"))?;
        let mut mixed = bob.clone();
        mixed.details.users.extend(alice.details.users.clone());
        mixed.public_subkeys.extend(alice.public_subkeys.clone());
        let key = accepted(&mixed.to_armored_string(ArmorOptions::default())?)?;
        assert_eq!(key.identities, ["Bob Example <bob@example.com>"]);
        let (published, _) = SignedPublicKey::from_string(&key.body)?;
        assert_eq!(published.public_subkeys.len(), 0);

        // Only names of someone else are left: nothing to publish.
        mixed.details.users = alice.details.users;
        assert!(parse(&mixed.to_armored_string(ArmorOptions::default())?).is_err());
        assert!(alice.public_subkeys.iter().all(|subkey| {
            subkey
                .signatures
                .iter()
                .all(|signature| signature.typ() == Some(SignatureType::SubkeyBinding))
        }));
        Ok(())
    }

    #[test]
    fn openpgp_rsa_keys_need_2048_bits() -> Result<()> {
        assert_eq!(accepted(sample!("pgp_rsa2048.asc"))?.algorithm, "RSA");
        assert_eq!(
            parse(sample!("pgp_rsa1024.asc")),
            Err("RSA keys need at least 2048 bits.")
        );
        Ok(())
    }

    #[test]
    fn only_one_openpgp_key_is_taken() -> Result<()> {
        let good = sample!("bob.asc").trim();
        let (key, _) = SignedPublicKey::from_string(good)?;
        let twice = [key.to_bytes()?, key.to_bytes()?].concat();
        let mut block = String::from("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n");
        block.push_str(&general_purpose::STANDARD.encode(&twice));
        block.push_str("\n-----END PGP PUBLIC KEY BLOCK-----\n");
        assert!(parse(&block).is_err());
        for bad in [
            good.replace("BEGIN PGP PUBLIC KEY BLOCK", "BEGIN PGP MESSAGE"),
            good.lines().take(3).collect::<Vec<_>>().join("\n"),
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n-----END PGP PUBLIC KEY BLOCK-----".to_owned(),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
        // Text after the block is not published.
        assert_eq!(
            accepted(&format!("{good}\n<script>"))?.body,
            accepted(good)?.body
        );
        Ok(())
    }
}
