pub mod agent;
mod container;
pub mod database_name;
pub mod deadline;
mod evidence;
pub mod genesis;
pub mod keycloak;
pub mod logs;
pub mod mailpit;
pub mod metrics;
pub mod openbao;
pub mod ownership;
pub mod port;
pub mod postgres;
pub mod postgres_pair;
pub mod relay;
pub mod runtime;
pub mod rustfs;
pub mod sql;
mod upload;

use std::ffi::OsString;
use uuid::Uuid;

/// Forward only the LLVM profile sink when launching an instrumented fixture binary.
/// Clearing its environment otherwise sends child coverage to the source directory.
#[must_use]
pub fn coverage_environment() -> Option<(&'static str, OsString)> {
    const NAME: &str = "LLVM_PROFILE_FILE";
    std::env::var_os(NAME).map(|path| (NAME, path))
}

#[derive(Debug, Clone)]
pub struct TestNetwork {
    name: String,
}

impl TestNetwork {
    #[must_use]
    pub fn new(prefix: &str) -> Self {
        Self {
            name: unique_name(prefix),
        }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

pub(crate) fn unique_name(prefix: &str) -> String {
    format!("permesi-test-{prefix}-{}", Uuid::new_v4().simple())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_name_includes_prefix() {
        let name = unique_name("test");
        assert!(name.starts_with("permesi-test-test-"));
        assert!(name.len() > "permesi-test-test-".len());
    }

    #[test]
    fn test_network_name_includes_prefix() {
        let network = TestNetwork::new("net");
        assert!(network.name().starts_with("permesi-test-net-"));
    }
}
