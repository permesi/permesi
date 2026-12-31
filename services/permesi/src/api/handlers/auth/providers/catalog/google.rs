use super::{AnswersFor, ClientAuthentication, Description, Identity, Issuer, Server};

/// <https://developers.google.com/identity/openid-connect/openid-connect>
/// <https://developers.google.com/identity/gsi/web/guides/verify-google-id-token>
pub(super) const PROVIDER: Description<'static> = Description {
    id: "google",
    name: "Google",
    summary: "Personal Gmail accounts and Google Workspace. Most people already have one.",
    setup: &[
        "Create a project in the Google Cloud console and open Google Auth Platform.",
        "Fill in Branding, and under Audience choose External to let any Google account in.",
        "Under Clients create a client of the type Web application, and enter the return address below as an authorized redirect URI.",
        "Copy the client ID and the client secret to this page.",
        "Publish the app under Audience. Until then only the test users you list there can use it.",
    ],
    console: Some("https://console.cloud.google.com/auth/overview"),
    icon: include_str!("google.svg"),
    server: Server::Fixed {
        issuer: Issuer::IsOrBare("https://accounts.google.com"),
        authorize: "https://accounts.google.com/o/oauth2/v2/auth",
        token: "https://oauth2.googleapis.com/token",
    },
    identity: Identity::IdToken {
        client: ClientAuthentication::Form,
    },
    names_issuer: true,
    choose_account: true,
    // Its guide for verifying ID tokens: only these addresses are authoritative.
    answers_for: AnswersFor::Hosted {
        own: &["gmail.com"],
    },
};
