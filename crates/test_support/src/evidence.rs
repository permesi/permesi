//! What the container engine knows about a fixture that did not become ready.
//!
//! The error of such a test only says that nobody answered. The state of the container, its
//! published ports with their listeners and the end of its log tell a server that never started
//! from a port that leads nowhere. Nothing here reads the environment or the command of the
//! container, and the lines in which an `OpenBao` development server prints its keys are left out.

use std::process::Command;

const LOG_LINES: &str = "20";

/// Describes the container called `name`. Every question to the engine has its own time limit,
/// and a failed one is part of the answer, so this never hides the error it belongs to.
pub(crate) fn of(name: &str) -> String {
    let state = "{{.State.Status}}, exit code {{.State.ExitCode}}, out of memory {{.State.OOMKilled}}, started {{.State.StartedAt}}";
    let Some(engine) = ["podman", "docker"]
        .into_iter()
        .find(|engine| ask(engine, &["inspect", "--format", "{{.Id}}", name]).0)
    else {
        return format!("container {name}: no engine knows it");
    };
    let ports = ask(engine, &["port", name]).1;
    let listeners: Vec<_> = ports
        .lines()
        .filter_map(|line| line.rsplit(':').next()?.trim().parse::<u16>().ok())
        .map(|port| ask("ss", &["-Hltnp", &format!("sport = :{port}")]).1)
        .collect();
    format!(
        "container {name}: {}\nports: {ports}\nlisteners: {}\nlast log lines:\n{}",
        ask(engine, &["inspect", "--format", state, name]).1,
        listeners.join("\n"),
        without_keys(&ask(engine, &["logs", "--tail", LOG_LINES, name]).1)
    )
}

fn ask(program: &str, arguments: &[&str]) -> (bool, String) {
    let asked = Command::new("timeout")
        .args(["10", program])
        .args(arguments)
        .output();
    match asked {
        Ok(output) => {
            let text = [output.stdout, output.stderr].concat();
            let text = String::from_utf8_lossy(&text).trim().to_owned();
            (output.status.success(), text)
        }
        Err(error) => (false, error.to_string()),
    }
}

fn without_keys(log: &str) -> String {
    log.lines()
        .filter(|line| !line.contains("Unseal Key") && !line.contains("Root Token"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn evidence_names_state_port_and_log() -> anyhow::Result<()> {
        let postgres = crate::postgres::PostgresContainer::start("bridge").await?;
        let evidence = of(postgres.container_name());
        assert!(evidence.contains("running, exit code 0"), "{evidence}");
        let port = format!(":{}", postgres.host_port());
        assert_eq!(evidence.matches(&port).count(), 2, "{evidence}");
        assert!(evidence.contains("database system"), "{evidence}");
        assert!(!evidence.contains("POSTGRES_PASSWORD"), "{evidence}");
        Ok(())
    }

    #[test]
    fn evidence_leaves_out_the_keys_of_openbao() {
        let log = "ready\nUnseal Key: abc\nRoot Token: def\nlast";
        assert_eq!(without_keys(log), "ready\nlast");
        assert!(of("permesi-test-of-nobody").contains("no engine knows it"));
    }
}
