use super::{AnswersFor, Description, IdForm, Identity, Issuer, Proof, Server};

/// <https://docs.discord.com/developers/topics/oauth2>
/// <https://docs.discord.com/developers/resources/user#user-object>
pub(super) const PROVIDER: Description<'static> = Description {
    id: "discord",
    name: "Discord",
    summary: "For gaming and other communities. Permesi sees the account, not its servers or messages.",
    setup: &[
        "Create an application in the Discord developer portal.",
        "Open its OAuth2 page and add the return address below as a redirect.",
        "Copy the client ID and the client secret from the same page.",
    ],
    console: Some("https://discord.com/developers/applications"),
    icon: include_str!("discord.svg"),
    server: Server::Fixed {
        issuer: Issuer::Is("https://discord.com"),
        authorize: "https://discord.com/oauth2/authorize",
        token: "https://discord.com/api/oauth2/token",
    },
    identity: Identity::UserEndpoint {
        address: "https://discord.com/api/v10/users/@me",
        scope: Some("identify"),
        email_scope: "identify email",
        id: IdForm::Digits,
    },
    names_issuer: true,
    choose_account: false,
    answers_for: AnswersFor::Verified(Proof::Account),
};
