use super::{AnswersFor, ClientAuthentication, Description, Identity, Proof, Server};

/// <https://docs.gitlab.com/integration/openid_connect_provider/>
pub(super) const PROVIDER: Description<'static> = Description {
    id: "gitlab",
    name: "GitLab",
    summary: "For developers with an account on GitLab.com, or on a GitLab server of your own.",
    setup: &[
        "On GitLab open the settings of your profile, a group or the whole server, then Applications.",
        "Add an application with the return address below as its redirect URI.",
        "Keep it confidential, and select openid and email. New people need a verified email address.",
        "Save it, then copy the application ID as client ID, and the secret.",
        "Choose Anyone only for a server you trust. Its operators can claim any email address.",
    ],
    console: None,
    icon: include_str!("gitlab.svg"),
    server: Server::Operated {
        usual: Some("https://gitlab.com"),
        authorize_path: "/oauth/authorize",
        token_path: "/oauth/token",
    },
    identity: Identity::IdToken {
        client: ClientAuthentication::Form,
    },
    names_issuer: false,
    choose_account: false,
    answers_for: AnswersFor::Verified(Proof::IdToken),
};
