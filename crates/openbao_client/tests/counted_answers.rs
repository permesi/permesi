//! A login whose answer cannot be read counts as failed. One test in a process of its own, because
//! the counts are those of the whole process.

use anyhow::Result;
use openbao_client::{approle_login, transport::answers};
use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

#[tokio::test]
async fn an_answer_that_cannot_be_read_counts_as_failed() -> Result<()> {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{"))
        .mount(&server)
        .await;
    let url = format!("{}/v1/auth/approle/login", server.uri());
    assert!(approle_login("test", &url, "secret", "role").await.is_err());
    assert_eq!(answers(), [("ok", 0), ("failed", 1), ("refused", 0)]);
    Ok(())
}
