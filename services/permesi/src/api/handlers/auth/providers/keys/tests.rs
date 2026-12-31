use super::{super::fake::Signer, *};
use anyhow::{Context as _, Result};
use serde_json::json;

fn count(keys: &[Value]) -> Option<usize> {
    KeySet::parse(json!({"keys":keys}).to_string().as_bytes()).map(|set| set.0.len())
}

fn with(key: &Value, name: &str, value: Value) -> Result<Value> {
    let mut key = key.clone();
    key.as_object_mut()
        .context("a key")?
        .insert(name.to_owned(), value);
    Ok(key)
}

/// An odd number with this many bits. No key has to exist for it.
fn modulus(bits: usize) -> String {
    let mut bytes = vec![0xff; bits.div_ceil(8)];
    if let Some(first) = bytes.first_mut()
        && !bits.is_multiple_of(8)
    {
        *first = 0xff >> (8 - bits % 8);
    }
    URL_SAFE_NO_PAD.encode(bytes)
}

#[test]
fn key_set_keeps_only_keys_that_can_check_a_signature() -> Result<()> {
    let rsa = Signer::rsa()?.jwk("one")?;
    let p256 = Signer::p256()?.jwk("two")?;
    assert_eq!(count(&[rsa.clone(), p256.clone()]), Some(2));
    for (key, name, value) in [
        (&rsa, "alg", json!("RS256")),
        (&rsa, "alg", json!("PS256")),
        (&p256, "alg", json!("ES256")),
        (&rsa, "key_ops", json!(["verify"])),
        (&rsa, "use", json!(null)),
        (&rsa, "x5c", json!(["ignored"])),
        (&rsa, "n", json!(modulus(2048))),
        (&rsa, "n", json!(modulus(4096))),
    ] {
        assert_eq!(count(&[with(key, name, value)?]), Some(1), "{name}");
    }
    for (key, name, value) in [
        (&rsa, "use", json!("enc")),
        (&rsa, "key_ops", json!(["encrypt"])),
        (&rsa, "alg", json!("none")),
        (&rsa, "alg", json!("HS256")),
        (&rsa, "alg", json!("RS512")),
        (&rsa, "alg", json!("RSA-OAEP")),
        (&rsa, "alg", json!("ES256")),
        (&p256, "alg", json!("RS256")),
        (&rsa, "kty", json!("oct")),
        (&rsa, "kty", json!("EC")),
        (&rsa, "n", json!("")),
        (&rsa, "n", json!("AAAA")),
        (&rsa, "n", json!("not base64!")),
        (&rsa, "n", json!(modulus(2047))),
        (&rsa, "n", json!(modulus(1024))),
        (&rsa, "n", json!(modulus(4097))),
        (&rsa, "e", json!("AQ")),
        (&rsa, "e", json!("Ag")),
        (&p256, "crv", json!("P-384")),
        (&p256, "x", json!("AAAA")),
        // Not on the curve.
        (&p256, "x", json!(URL_SAFE_NO_PAD.encode([7; 32]))),
    ] {
        let label = format!("{name}={value}");
        assert_eq!(count(&[with(key, name, value)?]), None, "{label}");
    }
    // One bad key does not take the good one away.
    let broken = with(&rsa, "n", json!(7))?;
    assert_eq!(count(&[broken, json!("text"), p256]), Some(1));
    Ok(())
}

#[test]
fn key_set_has_a_limit_and_a_form() -> Result<()> {
    let key = Signer::p256()?.jwk("one")?;
    assert_eq!(count(&vec![key.clone(); 100]), Some(100));
    assert_eq!(count(&vec![key; 101]), None);
    assert_eq!(count(&[]), None);
    for document in ["", "[]", "{}", r#"{"keys":{}}"#, r#"{"keys":[],"keys":[]}"#] {
        assert!(KeySet::parse(document.as_bytes()).is_none(), "{document}");
    }
    Ok(())
}

fn set(keys: &[Value]) -> Result<KeySet> {
    KeySet::parse(json!({"keys":keys}).to_string().as_bytes()).context("keys")
}

/// What a sign-in would make of this token.
fn verdict(keys: &KeySet, token: &str) -> Result<Checked, &'static str> {
    Signed::parse(token).map(|token| keys.check(&token))
}

#[test]
fn signature_counts_only_with_the_key_and_algorithm_of_the_server() -> Result<()> {
    let (rsa, p256, stranger) = (Signer::rsa()?, Signer::p256()?, Signer::rsa()?);
    let keys = set(&[rsa.jwk("r")?, p256.jwk("e")?])?;
    let claims = json!({"sub":"1"});
    for (signer, algorithm, kid) in [
        (&rsa, "RS256", "r"),
        (&rsa, "PS256", "r"),
        (&p256, "ES256", "e"),
    ] {
        for header in [
            json!({"alg":algorithm,"kid":kid}),
            json!({"alg":algorithm,"kid":kid,"typ":"jwt"}),
            json!({"alg":algorithm}),
        ] {
            let token = signer.sign(algorithm, &header, &claims)?;
            assert_eq!(verdict(&keys, &token), Ok(Checked::Valid), "{header}");
        }
    }

    // Signed by somebody else, or in another way than the header says.
    for (signer, algorithm, header, expected) in [
        (
            &stranger,
            "RS256",
            json!({"alg":"RS256","kid":"r"}),
            Checked::Invalid,
        ),
        (
            &stranger,
            "RS256",
            json!({"alg":"RS256","kid":"new"}),
            Checked::UnknownKey,
        ),
        (
            &stranger,
            "RS256",
            json!({"alg":"RS256"}),
            Checked::UnknownKey,
        ),
        (
            &rsa,
            "RS256",
            json!({"alg":"PS256","kid":"r"}),
            Checked::Invalid,
        ),
        (
            &rsa,
            "RS256",
            json!({"alg":"ES256","kid":"e"}),
            Checked::Invalid,
        ),
        (
            &rsa,
            "RS256",
            json!({"alg":"RS256","kid":"e"}),
            Checked::Invalid,
        ),
        (
            &p256,
            "ES256",
            json!({"alg":"RS256","kid":"e"}),
            Checked::Invalid,
        ),
        (
            &p256,
            "ES256",
            json!({"alg":"ES256","kid":"r"}),
            Checked::Invalid,
        ),
        // A key in the token is the choice of whoever made it.
        (
            &stranger,
            "RS256",
            json!({"alg":"RS256","kid":"r","jwk":stranger.jwk("r")?}),
            Checked::Invalid,
        ),
        (
            &stranger,
            "RS256",
            json!({"alg":"RS256","kid":"r","jku":"https://evil.example/keys"}),
            Checked::Invalid,
        ),
    ] {
        let token = signer.sign(algorithm, &header, &claims)?;
        assert_eq!(verdict(&keys, &token), Ok(expected), "{header}");
    }
    Ok(())
}

#[test]
fn signature_header_never_opens_another_way() -> Result<()> {
    let rsa = Signer::rsa()?;
    let keys = set(&[rsa.jwk("r")?])?;
    let claims = json!({"sub":"1"});
    for header in [
        json!({"alg":"none","kid":"r"}),
        json!({"alg":"None"}),
        json!({"alg":"HS256","kid":"r"}),
        json!({"alg":"RS512","kid":"r"}),
        json!({"alg":"rs256","kid":"r"}),
        json!({"alg":["RS256"],"kid":"r"}),
        json!({"kid":"r"}),
        json!({"alg":"RS256","kid":7}),
        json!({"alg":"RS256","kid":"r","crit":["exp"]}),
        json!({"alg":"RS256","kid":"r","crit":null}),
        json!({"alg":"RS256","kid":"r","typ":"at+jwt"}),
        json!({"alg":"RS256","kid":"r","typ":"logout+jwt"}),
    ] {
        let token = rsa.sign("RS256", &header, &claims)?;
        assert!(verdict(&keys, &token).is_err(), "{header}");
    }
    // The public key and the client secret are no keys for a shared-secret signature.
    let part = |value: &str| URL_SAFE_NO_PAD.encode(value);
    for secret in [rsa.jwk("r")?.to_string(), "a-client-secret".to_owned()] {
        use hmac::{Hmac, KeyInit as _, Mac as _};
        let signed = format!("{}.{}", part(r#"{"alg":"HS256","kid":"r"}"#), part("{}"));
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes())?;
        mac.update(signed.as_bytes());
        let token = format!(
            "{signed}.{}",
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        );
        assert!(verdict(&keys, &token).is_err());
    }
    // Two members with one name: programs read different ones.
    let twice = part(r#"{"alg":"none","alg":"RS256","kid":"r"}"#);
    assert!(verdict(&keys, &format!("{twice}.e30.AAAA")).is_err());

    let good = rsa.sign("RS256", &json!({"alg":"RS256","kid":"r"}), &claims)?;
    assert_eq!(verdict(&keys, &good), Ok(Checked::Valid));
    let parts: Vec<&str> = good.split('.').collect();
    let [header, body, signature] = parts.as_slice() else {
        anyhow::bail!("three parts");
    };
    let other = part(r#"{"sub":"2"}"#);
    assert_eq!(
        verdict(&keys, &format!("{header}.{other}.{signature}")),
        Ok(Checked::Invalid)
    );
    let short: String = signature.chars().take(signature.len() - 4).collect();
    assert_ne!(
        verdict(&keys, &format!("{header}.{body}.{short}")),
        Ok(Checked::Valid)
    );
    assert_eq!(
        verdict(&keys, &format!("{header}.{body}.")),
        Ok(Checked::Invalid)
    );
    for token in [
        String::new(),
        "a.b".into(),
        format!("{header}.{body}"),
        format!("{header}..{signature}"),
        format!("{good}.x"),
        format!("{good}="),
        format!("{good}\n"),
    ] {
        assert!(verdict(&keys, &token).is_err(), "{token}");
    }
    Ok(())
}

/// The algorithm of a key binds it, and two keys that fit are one too many.
#[test]
fn signature_needs_exactly_one_fitting_key() -> Result<()> {
    let (one, two, p256) = (Signer::rsa()?, Signer::rsa()?, Signer::p256()?);
    let claims = json!({});
    let named = one.sign("RS256", &json!({"alg":"RS256","kid":"a"}), &claims)?;
    let unnamed = one.sign("RS256", &json!({"alg":"RS256"}), &claims)?;

    let both = set(&[one.jwk("a")?, two.jwk("b")?])?;
    assert_eq!(verdict(&both, &named), Ok(Checked::Valid));
    assert_eq!(verdict(&both, &unnamed), Ok(Checked::Invalid));
    let same_name = set(&[one.jwk("a")?, two.jwk("a")?])?;
    assert_eq!(verdict(&same_name, &named), Ok(Checked::Invalid));
    let other_type = set(&[one.jwk("a")?, p256.jwk("a")?])?;
    assert_eq!(verdict(&other_type, &named), Ok(Checked::Valid));
    assert_eq!(verdict(&other_type, &unnamed), Ok(Checked::Valid));
    let bound = set(&[with(&one.jwk("a")?, "alg", json!("PS256"))?])?;
    assert_eq!(verdict(&bound, &named), Ok(Checked::Invalid));
    Ok(())
}
