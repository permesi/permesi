//! What the console sends, reads and writes into its ready texts.

use super::*;
use crate::published_api::matches_schema;
use serde_json::json;
use std::{error::Error, process::Command};

const ID: &str = "0195f3a8-7c4e-4b12-9a03-4f8d21e6c910";

#[test]
fn machine_requests_match_the_published_api() -> Result<(), Box<dyn Error>> {
    let create = serde_json::to_value(CreateMachineRequest {
        name: "Agent".to_owned(),
        scopes: vec!["metrics:write".to_owned()],
        shared_with_people: false,
    })?;
    matches_schema("CreateMachineRequest", &create)?;
    let stop = serde_json::to_value(PatchMachineRequest {
        disabled: Some(true),
        ..PatchMachineRequest::default()
    })?;
    assert_eq!(stop, json!({"disabled":true}));
    matches_schema("PatchMachineRequest", &stop)?;
    let scopes = serde_json::to_value(MachineScopesRequest {
        expected_scopes: vec!["metrics:read".to_owned()],
        scopes: Vec::new(),
        shared_with_people: true,
    })?;
    matches_schema("MachineScopesRequest", &scopes)?;
    let first = serde_json::to_value(CreateMachineSecretRequest {
        expected_current: None,
        keep_old_seconds: 86_400,
    })?;
    assert_eq!(first, json!({"keep_old_seconds":86_400}));
    let next = serde_json::to_value(CreateMachineSecretRequest {
        expected_current: Some(ID.to_owned()),
        keep_old_seconds: 900,
    })?;
    matches_schema("CreateMachineSecretRequest", &next)
}

#[test]
fn machine_responses_match_the_published_api() -> Result<(), Box<dyn Error>> {
    let machine = json!({"id":ID,"name":"Agent","scopes":["metrics:write"],"created_at":"t",
        "updated_at":"t","disabled_at":null,"last_used_at":null});
    matches_schema("MachineResponse", &machine)?;
    let secret =
        json!({"id":ID,"created_at":"t","expires_at":null,"revoked_at":null,"last_used_at":"t"});
    matches_schema("MachineSecretResponse", &secret)?;
    let seen = json!({"secret_id":ID,"network":null,"first_seen":"t","last_seen":"t","times":3});
    matches_schema("SeenFromResponse", &seen)?;
    let detail = json!({"machine":machine,"secrets":[secret],"seen_from":[seen]});
    matches_schema("MachineDetailResponse", &detail)?;
    let read: MachineDetail = serde_json::from_value(detail)?;
    assert_eq!(read.current_secret().as_deref(), Some(ID));
    let issued = json!({"credential":secret,"client_secret":"text","previous":null});
    matches_schema("IssuedMachineSecretResponse", &issued)?;
    let created = json!({"machine":machine,"credential":issued});
    matches_schema("CreatedMachineResponse", &created)?;
    let read: CreatedMachine = serde_json::from_value(created)?;
    assert_eq!(read.credential.client_secret, "text");
    Ok(())
}

fn secret(expires_at: Option<&str>, revoked_at: Option<&str>) -> MachineSecret {
    MachineSecret {
        id: ID.to_owned(),
        created_at: "t".to_owned(),
        expires_at: expires_at.map(str::to_owned),
        revoked_at: revoked_at.map(str::to_owned),
        last_used_at: None,
    }
}

#[test]
fn machine_secret_state_tells_which_ones_still_work() {
    for (value, over, state, works) in [
        (secret(None, None), true, SecretState::Current, true),
        (secret(Some("t"), None), false, SecretState::Old, true),
        (secret(Some("t"), None), true, SecretState::Expired, false),
        (secret(None, Some("t")), false, SecretState::Ended, false),
        (
            secret(Some("t"), Some("t")),
            false,
            SecretState::Ended,
            false,
        ),
    ] {
        assert_eq!(value.state(|_| over), state);
        assert_eq!(state.works(), works);
    }
}

/// A new secret never takes the place of one that already has an end or was ended.
#[test]
fn machine_current_secret_has_no_end() {
    let detail = MachineDetail {
        machine: Machine {
            id: ID.to_owned(),
            name: String::new(),
            scopes: Vec::new(),
            created_at: String::new(),
            updated_at: String::new(),
            disabled_at: None,
            last_used_at: None,
        },
        secrets: vec![secret(Some("t"), None), secret(None, Some("t"))],
        seen_from: Vec::new(),
    };
    assert_eq!(detail.current_secret(), None);
}

#[test]
fn machine_search_recognises_secrets() {
    let random = "A".repeat(43);
    for text in [
        format!("pms.{ID}.{random}"),
        format!("  secret=pms.{ID}"),
        format!("pcs.{ID}.x"),
        random.clone(),
        format!("x {random}"),
    ] {
        assert!(holds_secret(&text), "{text}");
    }
    for text in [ID, "pms.", "Agent of server 12", "pms.short", &random[1..]] {
        assert!(!holds_secret(text), "{text}");
    }
    // A cut in the middle of a character must not stop the page.
    assert!(!holds_secret(&format!("pms.{}", "é".repeat(40))));
}

fn setup(scopes: &[&str]) -> Setup {
    Setup {
        issuer: "https://auth.example.com".to_owned(),
        audience: "https://auth.example.com/apps/app".to_owned(),
        machine: ID.to_owned(),
        scopes: scopes.iter().map(|&scope| scope.to_owned()).collect(),
    }
}

#[test]
fn machine_setup_has_the_real_values() -> Result<(), &'static str> {
    let setup = setup(&["metrics:write", "metrics:read"]);
    let vmagent = setup.vmagent()?;
    assert!(vmagent.contains(&format!("-remoteWrite.oauth2.clientID={ID}\n")));
    assert!(vmagent.contains("\n-remoteWrite.oauth2.tokenUrl=https://auth.example.com/token\n"));
    assert!(vmagent.ends_with("'-remoteWrite.oauth2.scopes=\"metrics:write;metrics:read\"'"));
    let envoy = setup.envoy()?;
    for line in [
        r#"      issuer: "https://auth.example.com""#,
        r#"      audiences: ["https://auth.example.com/apps/app"]"#,
        r#"        uri: "https://auth.example.com/.well-known/jwks.json""#,
        r#"          scopes: ["metrics:write", "metrics:read"]"#,
        r#"          claims: [{name: principal_kind, values: ["machine"]}]"#,
    ] {
        assert!(envoy.lines().any(|text| text == line), "{line}\n{envoy}");
    }
    Ok(())
}

/// The server, vmagent and Envoy Gateway each have a limit. A text beyond it would fail.
#[test]
fn machine_setup_shows_no_text_that_fails() {
    let many = |count: usize, length: usize| {
        let names: Vec<_> = (0..count).map(|n| format!("m:{n:0>length$}")).collect();
        let names: Vec<_> = names.iter().map(String::as_str).collect();
        setup(&names)
    };
    let most = many(64, 3);
    assert!(most.curl().is_ok() && most.vmagent().is_ok());
    // 32 names of 127 and the 31 spaces between them have 4,095 bytes, one longer name 4,096.
    let mut long = many(32, 125);
    assert!(long.curl().is_ok());
    long.scopes
        .iter_mut()
        .take(1)
        .for_each(|name| name.push('x'));
    assert!(long.curl().is_ok() && long.vmagent().is_ok());
    long.scopes
        .iter_mut()
        .take(1)
        .for_each(|name| name.push('x'));
    for setup in [many(65, 3), long] {
        assert_eq!(setup.curl(), Err(TOO_MANY_FOR_TOKEN));
        assert_eq!(setup.vmagent(), Err(TOO_MANY_FOR_TOKEN));
        assert_eq!(setup.envoy(), Err(TOO_MANY_FOR_ENVOY));
    }
    assert!(many(16, 3).envoy().is_ok());
    assert_eq!(many(17, 3).envoy(), Err(TOO_MANY_FOR_ENVOY));
    // 30 names of 128, in which all but the letters take three bytes, and 29 spaces. Together with
    // the 36 bytes before them, 8,192 is the most.
    let special = |letters: usize| {
        let mut setup = many(30, 3);
        let mut letters = letters;
        for name in &mut setup.scopes {
            let plain = letters.min(127);
            letters -= plain;
            *name = format!("{}:{}", "a".repeat(plain), "$".repeat(127 - plain));
        }
        setup
    };
    let bytes = |letters: usize| 36 + 30 * 128 * 3 - 2 * letters + 29 * 3;
    assert_eq!((bytes(1725), bytes(1726)), (8193, 8191));
    assert!(special(1726).curl().is_ok() && special(1726).vmagent().is_ok());
    assert_eq!(special(1725).curl(), Err(TOO_LONG_FOR_FORM));
    assert_eq!(special(1725).vmagent(), Err(TOO_LONG_FOR_FORM));
    for name in ["a:b;c", "a:%{HOME}"] {
        let setup = setup(&["metrics:write", name]);
        assert_eq!(setup.vmagent(), Err(UNUSABLE_IN_VMAGENT));
        assert!(setup.curl().is_ok() && setup.envoy().is_ok(), "{name}");
    }
}

/// Runs the text in a shell with a `curl` that shows its input and arguments. A name of a
/// permission is text and never a command, and the secret stays out of the arguments.
#[test]
fn machine_setup_for_curl_is_safe_in_a_shell() -> Result<(), Box<dyn Error>> {
    let name = "a:$(echo>&2;id)`id`'|;*";
    let script = format!(
        "cat() {{ printf %s the-secret; }}\ncurl() {{ command cat; printf '<%s>' \"$@\"; }}\n{}",
        setup(&["metrics:write", name]).curl()?
    );
    let output = Command::new("sh").arg("-c").arg(script).output()?;
    assert_eq!(
        String::from_utf8(output.stdout)?,
        format!(
            "user = \"{ID}:the-secret\"\n<--config><-><--data><grant_type=client_credentials><--data-urlencode><scope=metrics:write {name}><https://auth.example.com/token>"
        )
    );
    assert!(output.status.success());
    Ok(())
}
