//! Startup refuses a database whose applications belong to another issuer.

use super::*;
use crate::oauth::application::verify_issuer;

#[tokio::test]
async fn startup_requires_the_issuer_the_applications_were_created_for() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    assert!(verify_issuer(&f.db.pool, Some(ISSUER)).await.is_ok());
    for issuer in [None, Some("https://other.example")] {
        let refused = verify_issuer(&f.db.pool, issuer).await;
        assert!(refused.is_err_and(|error| error.to_string().contains(ISSUER)));
    }
    assert_eq!(
        f.call("DELETE", "", &f.token, None).await?.0,
        StatusCode::NO_CONTENT
    );
    assert!(verify_issuer(&f.db.pool, None).await.is_ok());
    Ok(())
}
