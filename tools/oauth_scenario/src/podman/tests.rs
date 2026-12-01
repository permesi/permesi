use super::Podman;
use std::path::Path;

fn engine(ignore_image_volumes: bool) -> Podman {
    Podman {
        socket: None,
        run_id: "run".into(),
        network: "ps-run".into(),
        names: Vec::new(),
        teardown: None,
        ignore_image_volumes,
    }
}

fn run_args(engine: &Podman) -> Vec<String> {
    engine
        .run_command(
            "ps-run-mailpit",
            Path::new("/tmp/env"),
            "docker.io/axllent/mailpit:v1.34.0",
            &[1025],
        )
        .as_std()
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect()
}

#[test]
fn native_mailpit_run_argv_ignores_image_volumes() {
    let args = run_args(&engine(true));
    assert!(args.iter().any(|arg| arg == "--image-volume=ignore"));
    assert_eq!(
        args.last().map(String::as_str),
        Some("docker.io/axllent/mailpit:v1.34.0")
    );
}

#[test]
fn default_run_argv_keeps_image_volume_behavior() {
    let args = run_args(&engine(false));
    assert!(!args.iter().any(|arg| arg.starts_with("--image-volume")));
    assert!(args.iter().any(|arg| arg == "--detach"));
}
