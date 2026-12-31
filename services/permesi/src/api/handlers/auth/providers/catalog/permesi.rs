use super::{AnswersFor, ClientAuthentication, Description, Identity, Proof, Server};

/// <https://github.com/permesi/permesi/blob/main/docs/connect-your-first-app.md>
/// <https://github.com/permesi/permesi/blob/main/services/permesi/src/oauth/userinfo.rs>
pub(super) const PROVIDER: Description<'static> = Description {
    id: "permesi",
    name: "Permesi",
    summary: "Another Permesi server, so that people with an account there can use it here.",
    setup: &[
        "On the other server open Applications and create one for a website with a server.",
        "Enter the return address below as its callback address.",
        "Allow the email scope for Anyone and decide there who can sign in.",
        "Copy the client ID and the client secret, and enter the address of that server.",
        "Choose Anyone only for a server you trust. Its operators can claim any email address.",
    ],
    console: None,
    icon: include_str!("permesi.svg"),
    server: Server::Operated {
        usual: None,
        authorize_path: "/authorize",
        token_path: "/token",
    },
    identity: Identity::IdToken {
        client: ClientAuthentication::Basic,
    },
    names_issuer: true,
    choose_account: false,
    answers_for: AnswersFor::Verified(Proof::UserInfo { path: "/userinfo" }),
};
