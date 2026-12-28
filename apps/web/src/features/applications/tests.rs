//! The console sends and reads what the published API describes.

use super::*;
use serde_json::{Value, json};
use std::{collections::BTreeSet, error::Error};

/// The fields of an object must be those of its schema: all required ones and no others.
fn matches_schema(name: &str, value: &Value) -> Result<(), Box<dyn Error>> {
    let openapi: Value =
        serde_json::from_str(include_str!("../../../../../docs/openapi/permesi.json"))?;
    let schema = openapi
        .pointer(&format!("/components/schemas/{name}"))
        .ok_or("Missing schema")?;
    let known: BTreeSet<&str> = schema
        .get("properties")
        .and_then(Value::as_object)
        .ok_or("Missing properties")?
        .keys()
        .map(String::as_str)
        .collect();
    let sent: BTreeSet<&str> = value
        .as_object()
        .ok_or("Expected an object")?
        .keys()
        .map(String::as_str)
        .collect();
    assert!(sent.is_subset(&known), "{name}: {sent:?} is not {known:?}");
    let required = schema.get("required").and_then(Value::as_array);
    for field in required.into_iter().flatten().filter_map(Value::as_str) {
        assert!(sent.contains(field), "{name} needs {field}");
    }
    Ok(())
}

#[test]
fn application_requests_match_the_published_api() -> Result<(), Box<dyn Error>> {
    let create = serde_json::to_value(CreateApplicationRequest {
        name: "Example shop".to_owned(),
        access: Access::Assigned,
        client: FirstClientRequest {
            client_type: ClientType::Confidential,
            redirect_uris: vec!["https://shop.example/callback".to_owned()],
            scopes: vec!["openid".to_owned()],
        },
    })?;
    assert_eq!(
        create,
        json!({"name":"Example shop","access":"assigned","client":{
            "client_type":"confidential",
            "redirect_uris":["https://shop.example/callback"],"scopes":["openid"]}})
    );
    matches_schema("CreateApplicationRequest", &create)?;
    matches_schema(
        "FirstClientRequest",
        create.get("client").ok_or("Missing client")?,
    )?;
    let pause = serde_json::to_value(PatchApplicationRequest {
        disabled: Some(true),
        ..Default::default()
    })?;
    assert_eq!(pause, json!({"disabled":true}));
    matches_schema("PatchApplicationRequest", &pause)?;
    let add = serde_json::to_value(AddPersonRequest {
        email: "alice@example.com".to_owned(),
        status: PersonStatus::Allowed,
    })?;
    assert_eq!(add, json!({"email":"alice@example.com","status":"allowed"}));
    matches_schema("AddPersonRequest", &add)?;
    matches_schema(
        "PutPersonRequest",
        &serde_json::to_value(PutPersonRequest {
            status: PersonStatus::Blocked,
        })?,
    )?;
    Ok(())
}

#[test]
fn application_responses_match_the_published_api() -> Result<(), Box<dyn Error>> {
    let application = json!({
        "id":"0195f3a8-7c4e-7b12-9a03-4f8d21e6c910","name":"Example shop","access":"everyone",
        "audience":"https://auth.example/apps/0195f3a8-7c4e-7b12-9a03-4f8d21e6c910",
        "created_at":"2026-12-28T00:00:00Z","updated_at":"2026-12-28T00:00:00Z","disabled_at":null
    });
    matches_schema("ApplicationResponse", &application)?;
    let read: ApplicationResponse = serde_json::from_value(application.clone())?;
    assert_eq!(read.issuer(), Some("https://auth.example"));
    let person =
        json!({"user_id":"id","email":"alice@example.com","status":"blocked","created_at":"t"});
    matches_schema("ApplicationUserResponse", &person)?;
    let read: ApplicationUser = serde_json::from_value(person)?;
    assert_eq!(read.status, PersonStatus::Blocked);
    let client = json!({
        "id":"internal","application_id":"app","client_id":"public","name":"Example shop",
        "client_type":"public","created_at":"t","updated_at":"t","disabled_at":null
    });
    let created = json!({"application":application,"client":client,"credential":null});
    matches_schema("CreatedApplicationResponse", &created)?;
    let read: CreatedApplication = serde_json::from_value(created)?;
    assert!(read.credential.is_none());
    Ok(())
}

/// An access rule this version does not know must not be shown as one it knows.
#[test]
fn application_access_refuses_unknown_rules() {
    assert!(serde_json::from_value::<Access>(json!("nobody")).is_err());
    assert!(serde_json::from_value::<PersonStatus>(json!("maybe")).is_err());
}

#[test]
fn issuer_is_unknown_for_an_unexpected_audience() -> Result<(), Box<dyn Error>> {
    let read: ApplicationResponse = serde_json::from_value(json!({
        "id":"app","name":"n","access":"everyone","audience":"https://auth.example/other/app",
        "created_at":"t","updated_at":"t","disabled_at":null
    }))?;
    assert_eq!(read.issuer(), None);
    Ok(())
}
