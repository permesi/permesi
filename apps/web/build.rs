#[path = "../../services/build_identity.rs"]
mod build_identity;

/// Generates frontend build provenance using the same Git metadata as the services.
fn main() {
    if let Err(e) = build_identity::write(false) {
        eprintln!("Failed to acquire build-time information: {e}");
        std::process::exit(1);
    }
}
