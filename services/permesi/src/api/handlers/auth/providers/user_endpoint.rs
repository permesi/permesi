//! Plain OAuth 2.0 with an address that describes the account, for providers without ID tokens.
//!
//! The access token comes directly from the provider's token endpoint for this code and this
//! registration. Fetch the account and, only if needed, its primary mailbox with the same
//! token, then drop it. A token from anywhere else must
//! never be passed here: OAuth alone does not say for whom one was issued. Only the permanent
//! identifier counts, never a name or an email address, which can belong to somebody else later.

use super::{
    catalog::{AnswersFor, ClientAuthentication, IdForm, Proof},
    entry::{Address, Person},
    wire::{Destination, RedeemError, Redemption, Wire},
};
use serde::Deserialize;
use serde_json::Value;

/// Longer than any 64-bit number.
const MAX_DIGITS: usize = 32;

#[derive(Deserialize)]
struct Account {
    id: Value,
    email: Option<Value>,
    verified: Option<Value>,
}

#[derive(Deserialize)]
struct Mailbox {
    primary: Value,
    email: Option<Value>,
    verified: Option<Value>,
}

/// Exchange the code once. A public profile address cannot replace the provider's
/// required primary mailbox proof. An absent scope grants no address evidence.
pub(super) async fn redeem(
    wire: &Wire,
    token: &str,
    address: &str,
    form: IdForm,
    redemption: &Redemption<'_>,
) -> Result<Person, RedeemError> {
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
    let account: Account = wire
        .account(Destination::Known, address, &access_token)
        .await?;
    let subject = identifier(&account.id, form)
        .ok_or(RedeemError::Refused("the account has no usable identifier"))?;
    let answers = redemption.answers;
    let email = match answers {
        AnswersFor::Verified(Proof::Account) => Address::confirmed(
            answers,
            account.email.as_ref(),
            account.verified.as_ref(),
            None,
        ),
        AnswersFor::Verified(Proof::Primary {
            endpoint,
            excluded_domain,
        }) if permits_email(tokens.scope.as_deref()) => {
            let url = format!("{endpoint}?per_page=100");
            match wire
                .account::<Vec<Mailbox>>(Destination::Known, &url, &access_token)
                .await
            {
                Ok(mailboxes) => primary(answers, &mailboxes, excluded_domain),
                Err(RedeemError::Refused(_)) => None,
                Err(error) => return Err(error),
            }
        }
        _ => None,
    };
    Ok(Person::new(subject, answers, email))
}

/// GitHub returns comma-separated scopes and normalizes user:email into its parent user.
fn permits_email(scope: Option<&str>) -> bool {
    scope.is_some_and(|scope| {
        scope
            .split(',')
            .any(|item| matches!(item.trim(), "user:email" | "user"))
    })
}

/// Require one unambiguous primary mailbox. Never substitute a verified secondary address.
fn primary(
    answers: &AnswersFor<'_>,
    mailboxes: &[Mailbox],
    excluded_domain: &str,
) -> Option<Address> {
    let mut primary = mailboxes
        .iter()
        .filter(|item| item.primary == Value::Bool(true));
    let mailbox = primary.next()?;
    if primary.next().is_some() {
        return None;
    }
    let address = Address::confirmed(
        answers,
        mailbox.email.as_ref(),
        mailbox.verified.as_ref(),
        None,
    )?;
    let (_, domain) = address.email().rsplit_once('@')?;
    (!domain.eq_ignore_ascii_case(excluded_domain)).then_some(address)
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
    fn primary_requires_scope_and_one_verified_non_alias() {
        for scope in [None, Some(""), Some("read:user"), Some("user:email:other")] {
            assert!(!permits_email(scope));
        }
        assert!(permits_email(Some("read:user, user:email")));
        assert!(permits_email(Some("user")));
        let answers = AnswersFor::Verified(Proof::Primary {
            endpoint: "https://provider.example/emails",
            excluded_domain: "alias.example",
        });
        let mailbox = |email: &str, primary: Value, verified: Value| Mailbox {
            email: Some(json!(email)),
            primary,
            verified: Some(verified),
        };
        let other = || mailbox("other@partner.example", json!(false), json!(true));
        let read = |entries: &[Mailbox]| {
            primary(&answers, entries, "alias.example").map(|address| address.email().to_owned())
        };
        let good = || mailbox("person@partner.example", json!(true), json!(true));
        assert_eq!(
            read(&[other(), good()]).as_deref(),
            Some("person@partner.example")
        );
        assert_eq!(read(&[good(), good()]), None);
        for bad in [
            mailbox("a@ALIAS.example", json!(true), json!(true)),
            mailbox("a@partner.example", json!("true"), json!(true)),
            mailbox("a@partner.example", json!(true), json!(false)),
            mailbox("a@partner.example", json!(true), json!("true")),
        ] {
            assert_eq!(read(&[other(), bad]), None);
        }
        for duplicate in ["primary", "email", "verified"] {
            let text = format!(
                r#"{{"primary":true,"verified":true,"email":"a@partner.example","{duplicate}":null}}"#
            );
            assert!(serde_json::from_str::<Mailbox>(&text).is_err());
        }
        let duplicate = r#"{"id":"1","verified":null,"verified":true}"#;
        assert!(serde_json::from_str::<Account>(duplicate).is_err());
    }

    #[test]
    fn an_account_names_its_identifier_once() {
        let read = |text: &str| serde_json::from_str::<Account>(text).is_ok();
        assert!(read(r#"{"id":1,"login":"alice"}"#));
        assert!(!read(r#"{"id":1,"id":2}"#));
        assert!(!read(r#"{"login":"alice"}"#));
    }
}
