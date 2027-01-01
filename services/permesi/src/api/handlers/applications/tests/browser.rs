//! The compiled console against the real session, operator and application code and `PostgreSQL`.

use super::*;
use crate::api::handlers::auth::{AdminConfig, AdminState};
use anyhow::ensure;
use std::sync::Arc;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

/// An operator creates an application, adds a person and reads the activity; the person cannot.
#[tokio::test]
#[ignore = "requires Chromium, Node and built WASM; run just web-test-browser"]
async fn applications_browser_real_postgres() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        anyhow::bail!("Browser fixture requires a container runtime");
    };
    let openbao = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/auth/token/lookup-self"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"data":{"policies":["permesi-operators"],"ttl":3600}})),
        )
        .expect(1)
        .mount(&openbao)
        .await;
    let transport = openbao_client::OpenBaoTransport::from_target(
        crate::APP_USER_AGENT,
        openbao_client::OpenBaoTarget::Tcp {
            base_url: openbao.uri(),
        },
    )?;
    let mut state = state(&f.db.pool)?;
    state.admin = Arc::new(AdminState::new(
        AdminConfig::new(openbao.uri()),
        f.db.pool.clone(),
        transport,
    )?);
    let app = crate::api::with_response_policy(
        crate::api::router().split_for_parts().0.with_state(state),
    );
    let person = insert_active_user(&f.db.pool, "person@applications.test").await?;
    let person_token = insert_session(&f.db.pool, person).await?;
    sqlx::query("UPDATE applications SET name=$2 WHERE id=$1")
        .bind(f.application)
        .bind("Application <img src=x onerror=\"window.__applicationXss=true\">")
        .execute(&f.db.pool)
        .await?;
    sqlx::query("INSERT INTO sign_in_activity(kind,outcome,method,user_id,application_id) VALUES ('app_sign_in','success','existing_session',$1,$2)")
        .bind(person).bind(f.application).execute(&f.db.pool).await?;
    sqlx::query("INSERT INTO sign_in_activity(kind,outcome,method,user_id,ip_address,bucket_start,bucket_key) VALUES ('login','incomplete','password',$1,'203.0.113.5',NOW(),'browser')")
        .bind(person).execute(&f.db.pool).await?;
    // Older than the rows above and more than one page, for the paging buttons.
    sqlx::query("INSERT INTO sign_in_activity(kind,outcome,method,user_id,created_at,last_at) SELECT 'login','success','passkey',$1,at,at FROM generate_series(1,60) n, LATERAL (SELECT NOW()-make_interval(hours=>n) AS at) t")
        .bind(f.owner).execute(&f.db.pool).await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let stop = tokio_util::sync::CancellationToken::new();
    let signal = stop.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(signal.cancelled_owned())
            .await
    });
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = tokio::process::Command::new("node")
        .arg(root.join("apps/web/tests/applications_console.mjs"))
        .env("PERMESI_APPLICATIONS_TEST_API", origin)
        .env("PERMESI_APPLICATIONS_TEST_ORIGIN", "https://permesi.dev")
        .env("PERMESI_APPLICATIONS_TEST_SESSION", &f.token)
        .env("PERMESI_APPLICATIONS_TEST_OTHER_SESSION", &person_token)
        .env(
            "PERMESI_APPLICATIONS_TEST_APPLICATION",
            f.application.to_string(),
        )
        .kill_on_drop(true)
        .output();
    let result = timeout(Duration::from_secs(150), output).await;
    stop.cancel();
    server.await??;
    let output = result??;
    ensure!(
        output.status.success(),
        "Applications browser failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    ensure!(
        String::from_utf8_lossy(&output.stdout).contains("applications browser passed"),
        "Browser completion marker missing"
    );
    let entries: Vec<(String, Uuid, String)> = sqlx::query_as(
        "SELECT a.name,u.user_id,u.status::text FROM application_users u JOIN applications a ON a.id=u.application_id",
    )
    .fetch_all(&f.db.pool)
    .await?;
    assert_eq!(
        entries,
        [("Browser shop".to_owned(), person, "allowed".to_owned())]
    );
    let machines: Vec<(String, Vec<String>, bool, i64)> = sqlx::query_as(
        "SELECT m.name, ARRAY(SELECT s.name FROM application_machine_scopes ms JOIN oauth_scopes s ON s.id=ms.scope_id WHERE ms.machine_id=m.id), m.disabled_at IS NOT NULL, (SELECT COUNT(*) FROM application_machine_secrets c WHERE c.machine_id=m.id AND c.revoked_at IS NOT NULL) FROM application_machines m",
    )
    .fetch_all(&f.db.pool)
    .await?;
    assert_eq!(
        machines,
        [(
            "Agent of server 12".to_owned(),
            vec!["metrics:write".to_owned()],
            true,
            2
        )]
    );
    Ok(())
}
