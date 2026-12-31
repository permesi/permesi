use super::{AnswersFor, ClientAuthentication, Description, Identity, Issuer, Proof, Server};

/// <https://learn.microsoft.com/entra/identity-platform/v2-oauth2-auth-code-flow>
/// <https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference>
/// <https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims>
/// <https://learn.microsoft.com/en-us/entra/identity-platform/scopes-oidc>
///
/// `sub` is different for every client ID, so replacing the registration ends all connections.
pub(super) const PROVIDER: Description<'static> = Description {
    id: "microsoft",
    name: "Microsoft",
    summary: "Personal Outlook, Hotmail and Xbox accounts, and the Microsoft 365 accounts of companies and schools.",
    setup: &[
        "Open App registrations in the Microsoft Entra admin center and choose New registration.",
        "As supported account types choose Any Entra ID Tenant + Personal Microsoft accounts.",
        "Add a redirect URI of the type Web with the return address below.",
        "Copy the Application (client) ID. Create a client secret under Certificates & secrets and copy its value, not its ID.",
        "For Anyone, open Manifest and add xms_edov to optionalClaims.idToken. Save the manifest. Microsoft must confirm the domain owner, even for personal accounts. This does not prove who reads the mailbox.",
        "Note when the secret expires. Enter a new one here before that day, and keep the registration: with another client ID everybody has to connect again.",
    ],
    console: Some("https://entra.microsoft.com"),
    icon: include_str!("microsoft.svg"),
    server: Server::Fixed {
        issuer: Issuer::PerTenant {
            before: "https://login.microsoftonline.com/",
            after: "/v2.0",
        },
        authorize: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        token: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
    },
    identity: Identity::IdToken {
        client: ClientAuthentication::Form,
    },
    names_issuer: false,
    choose_account: true,
    answers_for: AnswersFor::Verified(Proof::DomainOwner),
};
