//! The public keys of a server that operators added, and what they may be used for.
//!
//! Security boundary: a key says itself which algorithms fit it, and the header of a token never
//! widens that. Only RS256, PS256 and ES256 exist here, so a token without a signature, or one
//! signed with a shared secret, has nothing that could check it. Keys come from the pinned address of
//! the server and never from a token.

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ParsedPublicKey, RSA_PKCS1_2048_8192_SHA256, RSA_PSS_2048_8192_SHA256,
    RsaPublicKeyComponents,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, de::IgnoredAny};
use serde_json::Value;

/// Far more than the keys of any server.
pub(super) const MAX_KEYS_BYTES: usize = 128 * 1024;
const MAX_KEYS: usize = 100;
const RSA_BITS: std::ops::RangeInclusive<usize> = 2048..=4096;
const COORDINATE_BYTES: usize = 32;

/// How a server may sign its ID tokens (RFC 7518).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Algorithm {
    Rs256,
    Ps256,
    Es256,
}

impl Algorithm {
    pub(super) fn parse(name: &str) -> Option<Self> {
        match name {
            "RS256" => Some(Self::Rs256),
            "PS256" => Some(Self::Ps256),
            "ES256" => Some(Self::Es256),
            _ => None,
        }
    }
}

enum Public {
    Rsa(RsaPublicKeyComponents<Vec<u8>>),
    P256(ParsedPublicKey),
}

/// A key that can check a signature.
struct Key {
    id: Option<String>,
    /// The only algorithm it may be used with, if the server says so.
    algorithm: Option<Algorithm>,
    public: Public,
}

/// The usable keys of a server.
pub(super) struct KeySet(Vec<Key>);

#[derive(Deserialize)]
struct Published {
    keys: Vec<Value>,
}

/// The members that count (RFC 7517). Everything else, such as a certificate, is ignored.
#[derive(Deserialize)]
struct Jwk {
    kty: String,
    #[serde(rename = "use")]
    purpose: Option<String>,
    key_ops: Option<Vec<String>>,
    alg: Option<String>,
    kid: Option<String>,
    n: Option<String>,
    e: Option<String>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

impl KeySet {
    /// Reads a key set and leaves out every key that can't be used. Nothing if it is no key set, has
    /// too many keys, or none that is usable.
    pub(super) fn parse(document: &[u8]) -> Option<Self> {
        let published: Published = serde_json::from_slice(document).ok()?;
        if published.keys.len() > MAX_KEYS {
            return None;
        }
        let keys: Vec<Key> = published.keys.into_iter().filter_map(Key::parse).collect();
        (!keys.is_empty()).then_some(Self(keys))
    }

    /// Checks the signature with the one key that fits. Without a key ID that is the only key for the
    /// algorithm: trying several would hide a mistake.
    pub(super) fn check(&self, token: &Signed<'_>) -> Checked {
        let named = self
            .0
            .iter()
            .filter(|key| token.key_id.is_none() || key.id == token.key_id);
        if token.key_id.is_some() && named.clone().next().is_none() {
            return Checked::UnknownKey;
        }
        let mut fitting = named.filter(|key| key.fits(token.algorithm));
        match (fitting.next(), fitting.next()) {
            (Some(key), None) if key.signed(token) => Checked::Valid,
            // A server that names no keys may have replaced its only one.
            (Some(_) | None, None) if token.key_id.is_none() => Checked::UnknownKey,
            _ => Checked::Invalid,
        }
    }
}

/// What the keys say about a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Checked {
    Valid,
    Invalid,
    /// The server may have a new key that signed it.
    UnknownKey,
}

/// The header members that count (RFC 7515). Others can name keys or their addresses, such as `jwk`,
/// `jku` and `x5u`: whoever made the token wrote them, so they are never read.
#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: Option<String>,
    typ: Option<String>,
    #[serde(default, deserialize_with = "present")]
    crit: bool,
}

/// Whether a member is there, whatever its value.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    IgnoredAny::deserialize(deserializer).map(|_| true)
}

/// A token whose signature can be checked. Nothing in it is proven yet.
pub(super) struct Signed<'a> {
    algorithm: Algorithm,
    key_id: Option<String>,
    message: &'a [u8],
    signature: Vec<u8>,
}

impl<'a> Signed<'a> {
    pub(super) fn parse(token: &'a str) -> Result<Self, &'static str> {
        const MALFORMED: &str = "the ID token is malformed";
        let (message, signature) = token.rsplit_once('.').ok_or(MALFORMED)?;
        let (header, claims) = message.split_once('.').ok_or(MALFORMED)?;
        if claims.is_empty() || claims.contains('.') {
            return Err(MALFORMED);
        }
        let decoded = |part: &str| URL_SAFE_NO_PAD.decode(part).map_err(|_| MALFORMED);
        let header: Header = serde_json::from_slice(&decoded(header)?).map_err(|_| MALFORMED)?;
        if header.crit {
            return Err("the ID token needs an extension");
        }
        // A token made for another purpose, such as `at+jwt` or `logout+jwt`, says so here.
        if header
            .typ
            .is_some_and(|kind| !kind.eq_ignore_ascii_case("JWT"))
        {
            return Err("the token is no ID token");
        }
        let algorithm =
            Algorithm::parse(&header.alg).ok_or("the ID token has a refused algorithm")?;
        Ok(Self {
            algorithm,
            key_id: header.kid,
            message: message.as_bytes(),
            signature: decoded(signature)?,
        })
    }
}

impl Key {
    fn parse(value: Value) -> Option<Self> {
        let jwk: Jwk = serde_json::from_value(value).ok()?;
        let verifies = jwk
            .purpose
            .as_deref()
            .is_none_or(|purpose| purpose == "sig")
            && jwk
                .key_ops
                .as_ref()
                .is_none_or(|operations| operations.iter().any(|name| name == "verify"));
        if !verifies {
            return None;
        }
        let algorithm = match jwk.alg.as_deref() {
            Some(name) => Some(Algorithm::parse(name)?),
            None => None,
        };
        let public = match jwk.kty.as_str() {
            "RSA" => rsa(jwk.n.as_deref()?, jwk.e.as_deref()?)?,
            "EC" if jwk.crv.as_deref() == Some("P-256") => {
                p256(jwk.x.as_deref()?, jwk.y.as_deref()?)?
            }
            _ => return None,
        };
        let key = Self {
            id: jwk.kid,
            algorithm: None,
            public,
        };
        // A key that names an algorithm of another type is a mistake, not a choice.
        if algorithm.is_some_and(|algorithm| !key.fits(algorithm)) {
            return None;
        }
        Some(Self { algorithm, ..key })
    }

    /// Whether its type and its own statement allow this algorithm.
    fn fits(&self, wanted: Algorithm) -> bool {
        let possible = match self.public {
            Public::Rsa(_) => matches!(wanted, Algorithm::Rs256 | Algorithm::Ps256),
            Public::P256(_) => wanted == Algorithm::Es256,
        };
        possible && self.algorithm.is_none_or(|only| only == wanted)
    }

    fn signed(&self, token: &Signed<'_>) -> bool {
        let (message, signature) = (token.message, token.signature.as_slice());
        let result = match (&self.public, token.algorithm) {
            (Public::Rsa(key), Algorithm::Rs256) => {
                key.verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
            }
            (Public::Rsa(key), Algorithm::Ps256) => {
                key.verify(&RSA_PSS_2048_8192_SHA256, message, signature)
            }
            (Public::P256(key), Algorithm::Es256) => key.verify_sig(message, signature),
            _ => return false,
        };
        result.is_ok()
    }
}

fn number(encoded: &str) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    let start = bytes.iter().position(|byte| *byte != 0)?;
    bytes.get(start..).map(<[u8]>::to_vec)
}

fn rsa(modulus: &str, exponent: &str) -> Option<Public> {
    let (n, e) = (number(modulus)?, number(exponent)?);
    let unused = usize::try_from(n.first()?.leading_zeros()).ok()?;
    let bits = n.len().checked_mul(8)?.checked_sub(unused)?;
    if !RSA_BITS.contains(&bits) {
        return None;
    }
    let components = RsaPublicKeyComponents { n, e };
    components
        .to_parsed_public_key(&RSA_PKCS1_2048_8192_SHA256)
        .ok()?;
    Some(Public::Rsa(components))
}

/// The library checks that the point is on the curve.
fn p256(x: &str, y: &str) -> Option<Public> {
    let mut point = vec![4];
    for coordinate in [x, y] {
        let bytes = URL_SAFE_NO_PAD.decode(coordinate).ok()?;
        if bytes.len() != COORDINATE_BYTES {
            return None;
        }
        point.extend(bytes);
    }
    ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
        .ok()
        .map(Public::P256)
}

#[cfg(test)]
mod tests;
