use super::{AnswersFor, Description, IdForm, Identity, Issuer, Server};

/// <https://docs.github.com/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps>
pub(super) const PROVIDER: Description = Description {
    id: "github",
    name: "GitHub",
    summary: "For developers. Permesi asks for no permission and learns only which account it is.",
    setup: &[
        "In the settings of your GitHub account or organization open Developer settings, then OAuth apps.",
        "Choose New OAuth app. Use it only for this server.",
        "Enter the return address below as the authorization callback URL.",
        "Copy the client ID, generate a client secret and copy it too.",
    ],
    console: Some("https://github.com/settings/developers"),
    icon: include_str!("github.svg"),
    server: Server::Fixed {
        issuer: Issuer::Is("https://github.com/login/oauth"),
        authorize: "https://github.com/login/oauth/authorize",
        token: "https://github.com/login/oauth/access_token",
    },
    identity: Identity::UserEndpoint {
        address: "https://api.github.com/user",
        scope: None,
        id: IdForm::Number,
    },
    // GitHub announces `iss`, but its guide for OAuth apps doesn't mention it. A wrong one is refused.
    names_issuer: false,
    choose_account: true,
    answers_for: AnswersFor::Nobody,
};
