//! Exercise the real registration and callback routes for every kind of address proof.
//! Each provider gets a fresh database so a previous connection cannot hide a failed signup.

use super::*;
use crate::api::handlers::auth::{human_check::Mode, registration::Policy};
use wiremock::matchers::query_param;

const ADDRESS: &str = "new@partner.example";
const SUBJECT_ID: &str = "4711";

impl Case {
    /// Save the operator's choice through the API, including the registered issuer.
    async fn choose(&self, lab: &Lab, mode: &str) -> Result<(StatusCode, Value)> {
        lab.send(
            "PUT",
            &self.settings(),
            Some(json!({
                "enabled":true,"client_id":CLIENT_ID,"address":self.server,
                "entry":{"new_people":mode,"company_hours":24}
            })),
        )
        .await
    }

    /// Verify the public signup decision independently of the operator's settings.
    async fn offered(&self, lab: &Lab) -> Result<bool> {
        let (status, list) = lab.send("GET", "/v1/auth/providers", None).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list.pointer("/providers/0/provider"), Some(&json!(self.id)));
        list.pointer("/providers/0/accepts_new_people")
            .and_then(Value::as_bool)
            .context("signup flag")
    }

    /// Both rule routes must reject verifiers, before storing anything.
    async fn refuses_lists(&self, lab: &Lab) -> Result<()> {
        let (status, body) = self.choose(lab, "listed").await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.to_string().contains("provider_confirms_no_addresses"));
        let app = lab.application("Listed", "assigned").await?;
        for value in [ADDRESS, "@partner.example"] {
            for (url, body) in [
                (format!("{}/rules", self.settings()), json!({"value":value})),
                (
                    format!("/v1/applications/{app}/rules"),
                    json!({"provider":self.id,"value":value}),
                ),
            ] {
                let (status, answer) = lab.send("POST", &url, Some(body)).await?;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{}", self.id);
                assert!(
                    answer
                        .to_string()
                        .contains("provider_confirms_no_addresses")
                );
            }
        }
        assert_eq!(lab.count("SELECT count(*) FROM entry_rules").await?, 0);
        assert_eq!(
            lab.count("SELECT count(*) FROM identity_providers WHERE new_people='nobody'")
                .await?,
            1
        );
        Ok(())
    }

    /// A plausible but irrelevant claim must never substitute for the expected proof.
    fn evidence(&self, email: Option<&str>, verified: Option<Value>) -> Value {
        let mut data = serde_json::Map::new();
        data.insert("hd".into(), json!("partner.example"));
        if let Some(email) = email {
            data.insert("email".into(), json!(email));
        }
        let key = match self.id {
            "microsoft" => {
                data.insert("email_verified".into(), json!(true));
                "xms_edov"
            }
            "github" | "discord" => "verified",
            _ => "email_verified",
        };
        if let Some(proof) = verified {
            data.insert(key.into(), proof);
        }
        Value::Object(data)
    }

    /// Supply exactly the wire format and bearer binding documented for this provider.
    async fn simulate(
        &self,
        server: &MockServer,
        trip: &Trip,
        mut data: Value,
        status: u16,
    ) -> Result<()> {
        server.reset().await;
        let response = match self.says {
            Says::Token(issuer) => {
                let mut claims = Self::claims(issuer, trip, SUBJECT_ID)?;
                if self.id == "permesi" {
                    if data.get("sub").is_none() {
                        data.as_object_mut()
                            .context("fields")?
                            .insert("sub".into(), json!(SUBJECT_ID));
                    }
                    Mock::given(method("GET"))
                        .and(path("/sign-in.example.test/userinfo"))
                        .and(header("authorization", "Bearer unused"))
                        .respond_with(ResponseTemplate::new(status).set_body_json(data))
                        .mount(server)
                        .await;
                    // This field in an ID token does not count for this issuer.
                    let fields = claims.as_object_mut().context("claims")?;
                    fields.insert("email".into(), json!(ADDRESS));
                    fields.insert("email_verified".into(), json!(true));
                } else {
                    claims
                        .as_object_mut()
                        .context("claims")?
                        .extend(data.as_object().context("fields")?.clone());
                }
                token(&claims)
            }
            Says::Account(endpoint, kind) => {
                let (account, scope) = match kind {
                    Kind::Number => {
                        data.as_object_mut()
                            .context("fields")?
                            .insert("primary".into(), json!(true));
                        let others = json!([
                            {"email":"other@partner.example","verified":true,"primary":false},data
                        ]);
                        Mock::given(method("GET"))
                            .and(path("/api.github.com/user/emails"))
                            .and(query_param("per_page", "100"))
                            .and(header("authorization", "Bearer one-use"))
                            .respond_with(ResponseTemplate::new(status).set_body_json(others))
                            .mount(server)
                            .await;
                        (
                            json!({"id":4711,"email":ADDRESS,"verified":true}),
                            "user:email",
                        )
                    }
                    Kind::Text => {
                        data.as_object_mut()
                            .context("fields")?
                            .insert("id".into(), json!(SUBJECT_ID));
                        (data, "identify email")
                    }
                };
                Mock::given(method("GET"))
                    .and(path(endpoint))
                    .and(header("authorization", "Bearer one-use"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(account))
                    .mount(server)
                    .await;
                ResponseTemplate::new(200)
                    .set_body_json(json!({"access_token":"one-use","scope":scope}))
            }
        };
        Mock::given(method("POST"))
            .and(path(self.token))
            .respond_with(response)
            .mount(server)
            .await;
        Ok(())
    }

    /// Return without an existing login. Scope and endpoints are checked on every trip.
    async fn arrive(&self, lab: &Lab, data: Value, status: u16) -> Result<Landing> {
        let trip = lab.leave(&self.login()).await?;
        let scope = match self.id {
            "github" => "user:email",
            "discord" => "identify email",
            _ => "openid email",
        };
        assert_eq!(trip.sent("scope")?, scope);
        self.simulate(&lab.google, &trip, data, status).await?;
        let query = Self::query(&trip, self.returns)?;
        lab.land_at(&self.callback(), "none", Some(&trip.cookie), &query)
            .await
    }

    /// Refusals must roll back identity, origin, account and session together.
    async fn rejected(&self, lab: &Lab, data: Value, status: u16, code: &str) -> Result<()> {
        let counts = || {
            sqlx::query_as::<_, (i64, i64, i64, i64)>(
                "SELECT (SELECT count(*) FROM users),(SELECT count(*) FROM user_identities),
             (SELECT count(*) FROM user_origins),(SELECT count(*) FROM user_sessions)",
            )
            .fetch_one(lab.pool())
        };
        let before = counts().await?;
        self.arrive(lab, data, status)
            .await?
            .refused("/login", code);
        assert_eq!(counts().await?, before, "{}", self.id);
        Ok(())
    }

    /// Missing and non-Boolean proof, unusable addresses, denied scopes and wrong subjects.
    async fn rejects_bad_evidence(&self, lab: &Lab) -> Result<()> {
        for proof in [
            None,
            Some(json!(false)),
            Some(json!(null)),
            Some(json!("true")),
            Some(json!(1)),
        ] {
            self.rejected(
                lab,
                self.evidence(Some(ADDRESS), proof),
                200,
                "unverified_address",
            )
            .await?;
        }
        for email in [None, Some("malformed"), Some("a@@partner.example")] {
            self.rejected(
                lab,
                self.evidence(email, Some(json!(true))),
                200,
                "unverified_address",
            )
            .await?;
        }
        if self.id == "github" {
            for status in [403, 404] {
                self.rejected(
                    lab,
                    self.evidence(Some(ADDRESS), Some(json!(true))),
                    status,
                    "unverified_address",
                )
                .await?;
            }
            self.rejected(
                lab,
                self.evidence(Some("n@USERS.NOREPLY.GITHUB.COM"), Some(json!(true))),
                200,
                "unverified_address",
            )
            .await?;
        }
        if self.id == "permesi" {
            let mut data = self.evidence(Some(ADDRESS), Some(json!(true)));
            data.as_object_mut()
                .context("fields")?
                .insert("sub".into(), json!("other"));
            self.rejected(lab, data, 200, "failed").await?;
        }
        Ok(())
    }

    /// Prove that each successful session belongs to the original personal account.
    async fn accepted(&self, lab: &Lab, data: Value) -> Result<Uuid> {
        let landing = self.arrive(lab, data, 200).await?;
        assert_eq!(landing.location, newcomers::DONE, "{}", self.id);
        let session = landing.session.context("session")?;
        let user = sqlx::query_scalar(
            "SELECT u.id FROM users u JOIN user_origins o ON o.user_id=u.id
             JOIN user_sessions s ON s.user_id=u.id JOIN user_identities i ON i.user_id=u.id
             WHERE s.session_hash=$1 AND u.email=$2 AND u.email_verified_at IS NOT NULL
             AND o.provider=$3 AND NOT o.company AND ($4 OR o.organization IS NULL)
             AND i.provider=o.provider AND i.subject=o.subject AND o.subject=$5",
        )
        .bind(hash_session_token(&session))
        .bind(ADDRESS)
        .bind(self.id)
        .bind(self.id == "google")
        .bind(if self.id == "microsoft" {
            format!("{TENANT}:{SUBJECT_ID}")
        } else {
            SUBJECT_ID.to_owned()
        })
        .fetch_one(lab.pool())
        .await?;
        Ok(user)
    }
}

#[tokio::test]
async fn every_provider_admits_only_verified_newcomers_under_signup_policy() -> Result<()> {
    for case in &CASES {
        let mut lab = Lab::without_provider().await?;
        lab.f.confirm().await?;
        let (status, settings) = case.configure(&lab, case.server).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            settings.pointer("/entry/new_people"),
            Some(&json!("nobody"))
        );
        assert!(!case.offered(&lab).await?);
        if case.id != "google" {
            assert_eq!(
                settings.get("entry_modes"),
                Some(&json!(["nobody", "anyone"]))
            );
            case.refuses_lists(&lab).await?;
        }
        assert_eq!(case.choose(&lab, "anyone").await?.0, StatusCode::OK);
        assert!(case.offered(&lab).await?);
        let connect = lab.leave(&case.connection()).await?;
        case.left_correctly(&connect)?;
        case.rejects_bad_evidence(&lab).await?;
        case.rejected(
            &lab,
            case.evidence(Some(EMAIL), Some(json!(true))),
            200,
            "not_connected",
        )
        .await?;
        let valid = case.evidence(Some(ADDRESS), Some(json!(true)));
        for policy in strangers::refusals() {
            lab.restart(|auth| auth.with_signup_policy(policy))?;
            case.rejected(&lab, valid.clone(), 200, "not_connected")
                .await?;
        }
        let check = strangers::challenge(&lab, lab.google.uri(), Mode::Always, 0).await?;
        lab.restart(|auth| {
            auth.with_signup_policy(Policy::default())
                .with_human_check(Some(check))
        })?;
        case.rejected(&lab, valid.clone(), 200, "check_needed")
            .await?;
        lab.restart(|auth| {
            auth.with_human_check(None)
                .with_signup_policy(Policy::default().restricted(&["partner.example"]))
        })?;
        let first = case.accepted(&lab, valid.clone()).await?;
        lab.restart(|auth| auth.with_signup_policy(Policy::default().closed()))?;
        assert!(!case.offered(&lab).await?);
        assert_eq!(case.accepted(&lab, valid.clone()).await?, first);
        case.rejected(
            &lab,
            case.evidence(Some(ADDRESS), None),
            200,
            "unverified_address",
        )
        .await?;
        lab.restart(|auth| auth.with_signup_policy(Policy::default()))?;
        assert_eq!(case.choose(&lab, "nobody").await?.0, StatusCode::OK);
        assert!(!case.offered(&lab).await?);
        case.rejected(&lab, valid, 200, "not_connected").await?;
    }
    Ok(())
}

/// Check every exchange even on hosts without the PostgreSQL and `OpenBao` fixtures.
#[tokio::test]
async fn every_provider_reads_only_its_own_evidence() -> Result<()> {
    let server = MockServer::start().await;
    let transport =
        OpenBaoTransport::from_target("providers", OpenBaoTarget::parse(&server.uri())?)?;
    let globals = crate::cli::globals::GlobalArgs::new(server.uri(), transport);
    let providers = Providers::for_tests(globals, server.uri())?;
    let trip = Trip {
        address: String::new(),
        cookie: String::new(),
        session: String::new(),
        sent: Query::from([("nonce".into(), "n".into())]),
    };
    for case in &CASES {
        let provider = Provider::find(case.id).context("catalog entry")?;
        let exchange = || providers.test_exchange(provider, case.server, CLIENT_ID, "n");
        for (proof, expected) in [
            (Some(json!(true)), Some(ADDRESS)),
            (Some(json!("true")), None),
            (None, None),
        ] {
            case.simulate(&server, &trip, case.evidence(Some(ADDRESS), proof), 200)
                .await?;
            let (subject, address) = exchange().await?;
            let expected_subject = if case.id == "microsoft" {
                format!("{TENANT}:{SUBJECT_ID}")
            } else {
                SUBJECT_ID.to_owned()
            };
            assert_eq!(subject, expected_subject, "{}", case.id);
            assert_eq!(address.as_deref(), expected, "{}", case.id);
        }
        let mut valid = case.evidence(Some(ADDRESS), Some(json!(true)));
        if case.id == "github" {
            for status in [403, 404] {
                case.simulate(&server, &trip, valid.clone(), status).await?;
                assert!(exchange().await?.1.is_none());
            }
            case.simulate(&server, &trip, valid, 200).await?;
            Mock::given(method("POST"))
                .and(path(case.token))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"access_token":"one-use","scope":"read:user"})),
                )
                .with_priority(1)
                .mount(&server)
                .await;
            assert!(exchange().await?.1.is_none());
            assert_eq!(
                server.received_requests().await.context("requests")?.len(),
                2
            );
        } else if case.id == "permesi" {
            valid
                .as_object_mut()
                .context("fields")?
                .insert("sub".into(), json!("other"));
            case.simulate(&server, &trip, valid, 200).await?;
            assert!(exchange().await.is_err());
        }
    }
    Ok(())
}
