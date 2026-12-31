//! Servers that operators add themselves. Rows can name one, but no request can use it yet.

use super::*;

const ADDED: &str = "oidc_ab";
const UNKNOWN: &str = "nope";

/// Turned on in the database, with a connected account: more than any route can store.
async fn added_by_hand(lab: &Lab) -> Result<()> {
    lab.run(
        "INSERT INTO identity_providers (provider,client_id,client_secret,enabled,address,name,domains,
             authorization_endpoint,token_endpoint,jwks_uri,client_auth,names_issuer,pairwise,discovered_at)
         VALUES ('oidc_ab','client','vault:v1:x',TRUE,'https://a.example','Example',ARRAY['company.example'],
             'https://a.example/auth','https://a.example/token','https://a.example/keys','basic',FALSE,FALSE,NOW())",
    )
    .await?;
    lab.run(
        "INSERT INTO user_identities (user_id,provider,subject) SELECT id,'oidc_ab',id::text FROM users",
    )
    .await
}

#[tokio::test]
async fn added_server_is_as_unknown_as_any_other_text() -> Result<()> {
    let lab = Lab::new().await?;
    let lists = [
        "/v1/auth/providers",
        "/v1/me/providers",
        "/v1/admin/providers",
    ];
    let mut before = Vec::new();
    for list in lists {
        before.push(lab.send("GET", list, None).await?);
    }
    added_by_hand(&lab).await?;
    for (list, before) in lists.into_iter().zip(before) {
        assert_eq!(lab.send("GET", list, None).await?, before, "{list}");
    }

    let settings = json!({"enabled":true,"client_id":CLIENT_ID,"client_secret":CLIENT_SECRET});
    let rule = json!({"value":"@company.example"});
    let application = json!({"provider":ADDED,"value":"@company.example"});
    for (method, path, body) in [
        ("POST", "/v1/auth/provider/{}/login", None),
        ("GET", "/v1/auth/provider/{}/callback?state=x&code=x", None),
        ("POST", "/v1/me/providers/{}", None),
        ("DELETE", "/v1/me/providers/{}", None),
        ("PUT", "/v1/admin/providers/{}", Some(settings)),
        ("GET", "/v1/admin/providers/{}/rules", None),
        ("POST", "/v1/admin/providers/{}/rules", Some(rule)),
    ] {
        let unknown = lab
            .send(method, &path.replace("{}", UNKNOWN), body.clone())
            .await?;
        let added = lab.send(method, &path.replace("{}", ADDED), body).await?;
        assert!(added.0.is_client_error(), "{method} {path}: {added:?}");
        assert_eq!(added, unknown, "{method} {path}");
    }
    let rules = format!("/v1/applications/{}/rules", Uuid::new_v4());
    let (status, _) = lab.send("POST", &rules, Some(application)).await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    for (count, table) in [
        (
            1,
            "SELECT count(*) FROM identity_providers WHERE provider='oidc_ab' AND client_id='client'",
        ),
        (
            0,
            "SELECT count(*) FROM users WHERE NOT EXISTS (SELECT FROM user_identities WHERE user_id=users.id)",
        ),
        (0, "SELECT count(*) FROM provider_exchanges"),
        (0, "SELECT count(*) FROM entry_rules"),
    ] {
        assert_eq!(lab.count(table).await?, count, "{table}");
    }
    assert_eq!(lab.calls_to_google().await, 0);
    Ok(())
}
