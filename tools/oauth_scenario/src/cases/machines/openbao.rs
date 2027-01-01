//! The secret of a machine comes from `OpenBao`, as the guide shows it for a plain server.
//!
//! Flow Overview: applications get a key-value mount, a login and a policy of their own. The
//! `OpenBao` Agent signs in, reads the one path and replaces the file that vmagent reads. This
//! `OpenBao` also has the keys of Permesi and Genesis, so the same login is tried on all of them.

use super::{Context, Stack, run};
use crate::{
    error::{Failure, Result, Safe, check},
    infrastructure::{Infrastructure, OPENBAO_IMAGE},
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::{os::unix::fs::MetadataExt, time::Duration};
use tokio::time::sleep;

const PATH: &str = "apps/data/vmagent/server-12";
const ROLE: &str = "auth/apps-approle/role/vmagent-server-12";
const POLICY: &str = r#"path "apps/data/vmagent/server-12" { capabilities = ["read"] }
path "auth/token/renew-self" { capabilities = ["update"] }"#;
/// The configuration of the guide, with a short interval and the address of this run.
const AGENT: &str = r#"vault { address = "ADDRESS" }
auto_auth {
  method "approle" {
    mount_path = "auth/apps-approle"
    config = {
      role_id_file_path                   = "/etc/openbao-agent/role-id"
      secret_id_file_path                 = "/etc/openbao-agent/secret-id"
      remove_secret_id_file_after_reading = false
    }
  }
}
template_config { static_secret_render_interval = "5s" }
template {
  contents             = "{{ with secret \"apps/data/vmagent/server-12\" }}{{ .Data.data.client_secret | trimSpace }}{{ end }}"
  destination          = "/run/machine/secret"
  create_dest_dirs     = false
  perms                = "0440"
  backup               = false
  error_on_missing_key = true
}"#;
/// What else this `OpenBao` has. All of it exists and answers its administrator.
const FOREIGN: [&str; 10] = [
    "apps/data/vmagent/server-13",
    "apps/metadata/vmagent?list=true",
    "secret/permesi/data/config",
    "transit/permesi/keys/oidc-signing",
    "transit/permesi/keys/totp",
    "transit/genesis/keys/genesis-signing",
    "database/creds/permesi",
    "database/creds/genesis",
    "auth/approle/role/permesi/role-id",
    "sys/mounts",
];

/// Prepares `OpenBao` for one application, tries its login, and lets the Agent write the file.
pub async fn start(context: &mut Context<'_>, stack: &Stack, secret: &str) -> Result<()> {
    let bao = context.infrastructure;
    for (path, body) in [
        ("sys/mounts/apps", json!({"type": "kv-v2"})),
        ("sys/auth/apps-approle", json!({"type": "approle"})),
        ("sys/policies/acl/vmagent", json!({"policy": POLICY})),
        (
            ROLE,
            json!({"token_policies": ["vmagent"], "token_no_default_policy": true, "token_ttl": "1h"}),
        ),
        (FOREIGN[0], json!({"data": {"client_secret": "other"}})),
    ] {
        bao.openbao(Method::POST, path, Some(body)).await?;
    }
    put(bao, secret).await?;
    let (role_id, secret_id) = (format!("{ROLE}/role-id"), format!("{ROLE}/secret-id"));
    let role = bao.openbao(Method::GET, &role_id, None).await?;
    let role = text(&role, "/data/role_id")?;
    let login = bao
        .openbao(Method::POST, &secret_id, Some(json!({})))
        .await?;
    let login = text(&login, "/data/secret_id")?;
    confined(bao, stack, &role, &login).await?;

    // vmagent runs already. The Agent also leaves a file alone that has the same secret.
    std::fs::remove_file(&stack.secret).safe("Cannot remove the secret file.")?;
    let directory = context.private.0.join("openbao-agent");
    std::fs::create_dir(&directory).safe("Cannot create the directory of the Agent.")?;
    let config = AGENT.replace("ADDRESS", bao.openbao_address());
    for (name, data) in [
        ("role-id", role),
        ("secret-id", login),
        ("agent.hcl", config),
    ] {
        let name = format!("openbao-agent/{name}");
        context.private.write(&name, data.as_bytes())?;
    }
    let options = [
        "--user=0".into(),
        "--entrypoint=bao".into(),
        format!("--volume={}:/etc/openbao-agent:ro,z", directory.display()),
        format!("--volume={}:/run/machine:z", stack.directory()),
    ];
    let arguments = ["agent", "-config=/etc/openbao-agent/agent.hcl"].map(String::from);
    run(
        context.engine,
        "openbao-agent",
        &options,
        OPENBAO_IMAGE,
        &arguments,
    )
    .await?;
    for _ in 0..60 {
        if let Ok(file) = std::fs::metadata(&stack.secret) {
            let text = std::fs::read(&stack.secret).safe("Cannot read the secret file.")?;
            return check(
                file.mode() & 0o777 == 0o440 && text == secret.as_bytes(),
                "The Agent wrote another secret, or a file that others can read.",
            );
        }
        sleep(Duration::from_millis(500)).await;
    }
    Err(Failure::infrastructure(
        "The OpenBao Agent wrote no secret.",
    ))
}

/// Stores a secret with the line break that a terminal adds. The Agent has to remove it.
pub async fn put(bao: &Infrastructure, secret: &str) -> Result<()> {
    let body = json!({"data": {"client_secret": format!("{secret}\n")}});
    bao.openbao(Method::POST, PATH, Some(body)).await?;
    Ok(())
}

fn text(answer: &Value, field: &str) -> Result<String> {
    let text = answer.pointer(field).and_then(Value::as_str);
    text.map(str::to_owned)
        .ok_or_else(|| Failure::infrastructure("OpenBao left out a field."))
}

/// The login of the application reads its own path and is refused everywhere else.
async fn confined(bao: &Infrastructure, stack: &Stack, role: &str, secret: &str) -> Result<()> {
    let body = json!({"role_id": role, "secret_id": secret});
    let login = bao.openbao(Method::POST, "auth/apps-approle/login", Some(body));
    let token = text(&login.await?, "/auth/client_token")?;
    for path in [PATH].into_iter().chain(FOREIGN) {
        // The administrator first: a path that does not exist would be refused as well.
        bao.openbao(Method::GET, path, None).await?;
        let request = stack
            .client
            .get(format!("{}/v1/{path}", bao.openbao_address()));
        let answer = request.header("X-Vault-Token", &token).send().await;
        let status = answer.safe("OpenBao did not answer.")?.status();
        let expected = if path == PATH {
            StatusCode::OK
        } else {
            StatusCode::FORBIDDEN
        };
        if status != expected {
            println!("{path}: {status} instead of {expected}");
        }
        check(
            status == expected,
            "The login of an application reads too much or too little.",
        )?;
    }
    Ok(())
}
