//! Plain OAuth 2.0 with an address that describes the account, for providers without ID tokens.
//!
//! The access token comes directly from the provider's token endpoint for this code and this
//! registration, is used once for that address, and is dropped. A token from anywhere else must
//! never be passed here: OAuth alone does not say for whom one was issued. Only the permanent
//! identifier counts, never a name or an email address, which can belong to somebody else later.

use super::{
    catalog::{ClientAuthentication, IdForm},
    wire::{Destination, RedeemError, Redemption, Wire},
};
use serde::Deserialize;
use serde_json::Value;

/// Longer than any 64-bit number.
const MAX_DIGITS: usize = 32;

#[derive(Deserialize)]
struct Account {
    id: Value,
}

/// Exchanges the code and returns the permanent identifier of the account.
pub(super) async fn redeem(
    wire: &Wire,
    token: &str,
    address: &str,
    form: IdForm,
    redemption: &Redemption<'_>,
) -> Result<String, RedeemError> {
    let tokens = wire
        .exchange(
            Destination::Known,
            token,
            ClientAuthentication::Form,
            redemption,
        )
        .await?;
    let access_token = tokens
        .access_token
        .ok_or_else(|| RedeemError::Unavailable("the answer has no access token".to_owned()))?;
    let account: Account = wire.account(address, &access_token).await?;
    identifier(&account.id, form)
        .ok_or(RedeemError::Refused("the account has no usable identifier"))
}

/// Accepts exactly the documented form, so two accounts can never end up as the same text.
fn identifier(id: &Value, form: IdForm) -> Option<String> {
    match form {
        IdForm::Number => id.as_u64().filter(|id| *id > 0).map(|id| id.to_string()),
        IdForm::Digits => id
            .as_str()
            .filter(|id| {
                (1..=MAX_DIGITS).contains(&id.len())
                    && !id.starts_with('0')
                    && id.bytes().all(|byte| byte.is_ascii_digit())
            })
            .map(str::to_owned),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn identifier_accepts_only_the_documented_form() {
        assert_eq!(
            identifier(&json!(583_231), IdForm::Number).as_deref(),
            Some("583231")
        );
        assert_eq!(
            identifier(&json!("80351110224678912"), IdForm::Digits).as_deref(),
            Some("80351110224678912")
        );
        for id in [
            json!(0),
            json!(-1),
            json!(1.5),
            json!(1e3),
            json!("1"),
            json!(null),
            json!([1]),
        ] {
            assert_eq!(identifier(&id, IdForm::Number), None, "{id}");
        }
        for id in [
            json!(1),
            json!(""),
            json!("0"),
            json!("01"),
            json!("1 "),
            json!("-1"),
            json!("1a"),
            json!("१"),
            json!("1".repeat(33)),
            json!(null),
        ] {
            assert_eq!(identifier(&id, IdForm::Digits), None, "{id}");
        }
    }

    #[test]
    fn an_account_names_its_identifier_once() {
        let read = |text: &str| serde_json::from_str::<Account>(text).is_ok();
        assert!(read(r#"{"id":1,"login":"alice"}"#));
        assert!(!read(r#"{"id":1,"id":2}"#));
        assert!(!read(r#"{"login":"alice"}"#));
    }
}
