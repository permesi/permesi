//! TLS configuration shared utilities.
//!
//! Loads OpenBao-issued certificates from disk and builds a rustls server config that
//! always enforces HTTPS. The CA bundle is also loaded at startup to fail closed if
//! runtime trust material is missing. Mixed PEM bundles are parsed in one pass so
//! certificate order is preserved and multiple private keys are rejected. The watcher
//! checks the current bundle on its first tick and polls once per second so a replacement
//! rendered shortly before expiry can reach new TLS connections.

use anyhow::{Context, Result, anyhow};
use reqwest::Certificate;
use rustls::{
    RootCertStore, ServerConfig,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use rustls_pki_types::{
    CertificateDer, PrivateKeyDer,
    pem::{PemObject, SectionKind},
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    fs::File,
    io::{self, BufReader, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock, RwLock},
};
use tokio::time::{Duration, interval};
use tracing::{debug, error};

static TLS_PATHS: OnceLock<TlsPaths> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct TlsPaths {
    pem_bundle: PathBuf,
    extra_ca: Option<PathBuf>,
}

impl TlsPaths {
    #[must_use]
    pub fn new(pem_bundle: PathBuf, extra_ca: Option<PathBuf>) -> Self {
        Self {
            pem_bundle,
            extra_ca,
        }
    }

    #[must_use]
    pub fn pem_bundle_path(&self) -> &Path {
        &self.pem_bundle
    }

    #[must_use]
    pub fn extra_ca_path(&self) -> Option<&Path> {
        self.extra_ca.as_deref()
    }
}

/// Set the global TLS paths configuration.
///
/// This should be called once at application startup before any TLS operations
/// are attempted.
pub fn set_runtime_paths(paths: TlsPaths) {
    let _ = TLS_PATHS.set(paths);
}

/// Access configured TLS paths.
///
/// # Errors
/// Returns an error if TLS paths have not been configured.
pub fn runtime_paths() -> Result<&'static TlsPaths> {
    TLS_PATHS
        .get()
        .ok_or_else(|| anyhow!("TLS paths were not configured"))
}

#[derive(Debug)]
struct DynamicCertResolver {
    cert_key: Arc<RwLock<Arc<CertifiedKey>>>,
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, _client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        self.cert_key.read().ok().map(|k| k.clone())
    }
}

/// Load the TLS server configuration.
///
/// # Errors
/// Returns an error if certificate, key, or CA bundle cannot be read or parsed.
pub fn load_server_config() -> Result<ServerConfig> {
    let paths = runtime_paths()?;
    load_server_config_from(paths)
}

/// Load the CA certificates for outbound HTTPS clients (reqwest).
/// Returns an empty vector if no extra CA is configured.
///
/// # Errors
/// Returns an error if the configured CA bundle cannot be read or parsed.
pub fn load_reqwest_ca() -> Result<Vec<Certificate>> {
    let Ok(paths) = runtime_paths() else {
        return Ok(Vec::new());
    };
    if let Some(path) = paths.extra_ca_path() {
        return load_reqwest_ca_from(path);
    }
    Ok(Vec::new())
}

/// Where the HTTPS listener binds: one address of this host, or all of them when none is named.
///
/// It decides only who can connect. Which peers may name the client is a separate setting,
/// so a listener on loopback does not make its proxy trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenAddr {
    ip: Option<IpAddr>,
    port: u16,
}

impl ListenAddr {
    /// Checks the address of the command line.
    ///
    /// # Errors
    /// Returns an error for a multicast or broadcast address, where no connection can arrive.
    pub fn new(ip: Option<IpAddr>, port: u16) -> Result<Self> {
        let unusable =
            ip.is_some_and(|ip| ip.is_multicast() || ip == IpAddr::V4(Ipv4Addr::BROADCAST));
        anyhow::ensure!(
            !unusable,
            "--listen-addr needs an address of this host, such as 127.0.0.1"
        );
        Ok(Self { ip, port })
    }

    /// Binds the listener and returns the address to show. A named address has no fallback:
    /// listening anywhere else would be wider than what the operator asked for.
    ///
    /// # Errors
    /// Returns an error if the address is not available on this host or the port is taken.
    pub fn bind(self) -> Result<(TcpListener, String)> {
        let Some(ip) = self.ip else {
            return bind_dual_stack_listener(self.port);
        };
        let addr = SocketAddr::new(ip, self.port);
        let listener = if addr.is_ipv6() {
            bind_ipv6_dual_stack_listener(addr)?
        } else {
            bind_ipv4_listener(addr)?
        };
        let display = display_listener_addr(&listener)?;
        Ok((listener, display))
    }
}

impl std::fmt::Display for ListenAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.ip {
            Some(ip) => SocketAddr::new(ip, self.port).fmt(f),
            None => self.port.fmt(f),
        }
    }
}

/// Bind the HTTPS listener on all interfaces, preferring a dual-stack IPv6 socket.
///
/// The listener first tries `[::]:port` with `IPV6_V6ONLY` disabled so one socket
/// accepts both IPv6 and IPv4-mapped connections. If the host does not provide a
/// usable IPv6 stack, or a sandbox refuses IPv6 sockets with a permission error,
/// the helper falls back to `0.0.0.0:port`.
///
/// Both sockets set `SO_REUSEADDR` so a restarted process can rebind while
/// connections from the previous one linger in `TIME_WAIT`. On Linux this does
/// not let two live listeners share the port; that would need `SO_REUSEPORT`.
///
/// # Errors
/// Returns an error if neither the dual-stack IPv6 listener nor the IPv4 fallback
/// can be created and bound.
pub fn bind_dual_stack_listener(port: u16) -> Result<(TcpListener, String)> {
    let ipv6_addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0));
    match bind_ipv6_dual_stack_listener(ipv6_addr) {
        Ok(listener) => {
            let display = display_listener_addr(&listener)?;
            Ok((listener, display))
        }
        Err(err) if ipv6_unavailable(&err) => {
            let ipv4_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port));
            let listener = bind_ipv4_listener(ipv4_addr)
                .with_context(|| format!("Failed to bind IPv4 fallback listener on {ipv4_addr}"))?;
            let display = display_listener_addr(&listener)?;
            Ok((listener, display))
        }
        Err(err) => Err(err),
    }
}

fn load_reqwest_ca_from(path: &Path) -> Result<Vec<Certificate>> {
    let file = File::open(path)
        .with_context(|| format!("Failed to open TLS CA bundle: {}", path.display()))?;
    let mut reader = BufReader::new(file);

    // Extract all certificates, ignoring keys or other metadata in the bundle.
    let cert_ders = CertificateDer::pem_reader_iter(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("Failed to parse certificates from: {}", path.display()))?;

    if cert_ders.is_empty() {
        return Err(anyhow!("No certificates found in: {}", path.display()));
    }

    let mut certs = Vec::new();
    for der in cert_ders {
        certs
            .push(Certificate::from_der(&der).context("Failed to parse extracted CA certificate")?);
    }

    Ok(certs)
}

fn bind_ipv6_dual_stack_listener(addr: SocketAddr) -> Result<TcpListener> {
    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))
        .context("Failed to create IPv6 TCP socket")?;
    socket
        .set_only_v6(false)
        .context("Failed to configure IPv6 socket for dual-stack mode")?;
    socket
        .set_reuse_address(true)
        .context("Failed to enable address reuse on IPv6 socket")?;
    socket
        .bind(&addr.into())
        .with_context(|| format!("Failed to bind dual-stack IPv6 listener on {addr}"))?;
    socket
        .listen(1024)
        .context("Failed to listen on dual-stack IPv6 socket")?;
    socket
        .set_nonblocking(true)
        .context("Failed to mark dual-stack IPv6 listener non-blocking")?;
    Ok(socket.into())
}

fn bind_ipv4_listener(addr: SocketAddr) -> Result<TcpListener> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
        .context("Failed to create IPv4 TCP socket")?;
    socket
        .set_reuse_address(true)
        .context("Failed to enable address reuse on IPv4 socket")?;
    socket
        .bind(&addr.into())
        .with_context(|| format!("Failed to bind IPv4 listener on {addr}"))?;
    socket
        .listen(1024)
        .context("Failed to listen on IPv4 socket")?;
    socket
        .set_nonblocking(true)
        .context("Failed to mark IPv4 listener non-blocking")?;
    Ok(socket.into())
}

fn display_listener_addr(listener: &TcpListener) -> Result<String> {
    let local_addr = listener
        .local_addr()
        .context("Failed to read bound listener address")?;
    Ok(local_addr.to_string())
}

fn ipv6_unavailable(err: &anyhow::Error) -> bool {
    err.chain().any(|source| {
        source
            .downcast_ref::<io::Error>()
            .is_some_and(io_error_is_ipv6_unavailable)
    })
}

/// Classify socket errors that mean "no usable IPv6 here" rather than a real bind failure.
///
/// `PermissionDenied`/`EPERM` covers sandboxes (seccomp, LSMs) that refuse IPv6
/// sockets outright; the IPv4 fallback then still gets a chance to bind.
fn io_error_is_ipv6_unavailable(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::AddrNotAvailable | ErrorKind::PermissionDenied | ErrorKind::Unsupported
    ) || matches!(err.raw_os_error(), Some(1 | 43 | 47 | 49 | 93 | 97 | 99))
}

/// Loads server TLS using the installed provider or the services' AWS-LC default.
fn load_server_config_from(paths: &TlsPaths) -> Result<ServerConfig> {
    let initial_cert_key = load_certified_key(paths.pem_bundle_path())?;
    let shared_cert_key = Arc::new(RwLock::new(Arc::new(initial_cert_key)));

    let resolver = Arc::new(DynamicCertResolver {
        cert_key: shared_cert_key.clone(),
    });

    spawn_watcher(shared_cert_key, paths.clone(), Duration::from_secs(1));

    let _ca = load_root_store(paths.pem_bundle_path())?;

    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

/// Reads the certificate and its key, and refuses a key that belongs to another certificate: with
/// one, the service would start and then fail every connection.
fn load_certified_key(path: &Path) -> Result<CertifiedKey> {
    let (certs, key) = load_bundle(path)?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    CertifiedKey::from_der(certs, key, &provider)
        .context("The certificate and the private key of the TLS bundle cannot be used together")
}

/// Track the last successful reload. The first tick rereads the bundle
/// because the Agent may already have replaced the file seen by the startup loader.
fn spawn_watcher(target: Arc<RwLock<Arc<CertifiedKey>>>, paths: TlsPaths, poll_interval: Duration) {
    tokio::spawn(async move {
        let mut interval = interval(poll_interval);
        let mut last_modified = None;

        loop {
            interval.tick().await;

            match tokio::fs::metadata(paths.pem_bundle_path()).await {
                Ok(m) => {
                    let modified = m.modified().ok();
                    // A projected volume can switch to a new inode with the same timestamp.
                    #[cfg(unix)]
                    let modified =
                        modified.map(|time| (time, std::os::unix::fs::MetadataExt::ino(&m)));

                    if modified.is_none() || modified != last_modified {
                        let bundle = paths.pem_bundle_path().to_owned();
                        // Offload blocking file I/O to a dedicated thread
                        match tokio::task::spawn_blocking(move || load_certified_key(&bundle)).await
                        {
                            Ok(Ok(new_key)) => {
                                if let Ok(mut w) = target.write() {
                                    *w = Arc::new(new_key);
                                    debug!("TLS certificate reloaded");
                                    last_modified = modified;
                                }
                            }
                            Ok(Err(e)) => {
                                debug!("TLS reload check failed (expected during rotation): {}", e);
                            }
                            Err(e) => {
                                error!("TLS watcher spawn_blocking failed: {}", e);
                            }
                        }
                    }
                }
                Err(e) => {
                    debug!("TLS watcher failed to read metadata (transient?): {}", e);
                }
            }
        }
    });
}

/// Parses a mixed TLS bundle in one pass, rejecting missing or multiple private keys.
/// The key material is never included in parse errors or logs.
fn load_bundle(path: &Path) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let file = File::open(path)
        .with_context(|| format!("Failed to open TLS bundle: {}", path.display()))?;
    let mut reader = BufReader::new(file);

    let mut certs = Vec::new();
    let mut key = None;

    for item in <(SectionKind, Vec<u8>)>::pem_reader_iter(&mut reader) {
        let (kind, der) = item.context("Failed to parse PEM item")?;
        if kind == SectionKind::Certificate {
            certs.push(CertificateDer::from(der));
        } else if let Some(parsed_key) = PrivateKeyDer::from_pem(kind, der) {
            if key.is_some() {
                return Err(anyhow!("Multiple private keys found in bundle"));
            }
            key = Some(parsed_key);
        }
    }

    let key = key.ok_or_else(|| anyhow!("No private key found in bundle: {}", path.display()))?;
    if certs.is_empty() {
        return Err(anyhow!(
            "No certificates found in bundle: {}",
            path.display()
        ));
    }

    Ok((certs, key))
}

fn load_root_store(path: &Path) -> Result<RootCertStore> {
    let file = File::open(path)
        .with_context(|| format!("Failed to open TLS CA bundle: {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let certs = CertificateDer::pem_reader_iter(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("Failed to read TLS CA bundle: {}", path.display()))?;
    if certs.is_empty() {
        return Err(anyhow!("TLS CA bundle is empty: {}", path.display()));
    }
    let mut store = RootCertStore::empty();
    let (added, _) = store.add_parsable_certificates(certs);
    if added == 0 {
        return Err(anyhow!(
            "No valid CA certificates found in {}",
            path.display()
        ));
    }
    Ok(store)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair};
    use std::{net::SocketAddr, path::PathBuf};
    use uuid::Uuid;
    fn missing_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("utils-tls-test-{label}-{}", Uuid::new_v4()))
    }

    #[test]
    fn load_bundle_missing_fails() {
        let path = missing_path("bundle");
        assert!(load_bundle(&path).is_err());
    }

    #[test]
    fn load_root_store_missing_fails() {
        let path = missing_path("ca");
        assert!(load_root_store(&path).is_err());
    }

    #[test]
    fn load_bundle_missing_key_fails() {
        let dir = std::env::temp_dir().join(format!("utils-tls-test-no-key-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let bundle_path = dir.join("no_key.pem");
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        std::fs::write(&bundle_path, cert.cert.pem()).unwrap();
        assert!(load_bundle(&bundle_path).is_err());
    }

    #[test]
    fn load_bundle_missing_cert_fails() {
        let dir = std::env::temp_dir().join(format!("utils-tls-test-no-cert-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let bundle_path = dir.join("no_cert.pem");
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        std::fs::write(&bundle_path, cert.signing_key.serialize_pem()).unwrap();
        assert!(load_bundle(&bundle_path).is_err());
    }

    #[test]
    fn load_bundle_multiple_keys_fails() {
        let dir = std::env::temp_dir().join(format!("utils-tls-test-multi-key-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let bundle_path = dir.join("multi_key.pem");
        let first_cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let updated_cert = rcgen::generate_simple_self_signed(vec!["other".to_string()]).unwrap();
        let mut content = String::new();
        content.push_str(&first_cert.signing_key.serialize_pem());
        content.push_str(&updated_cert.signing_key.serialize_pem());
        content.push_str(&first_cert.cert.pem());
        std::fs::write(&bundle_path, content).unwrap();
        assert!(load_bundle(&bundle_path).is_err());
    }

    #[test]
    fn load_bundle_recognizes_sec1_and_pkcs1_private_key_labels() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        for (label, is_expected_variant) in [
            (
                "EC PRIVATE KEY",
                (|key: &PrivateKeyDer<'_>| matches!(key, PrivateKeyDer::Sec1(_)))
                    as fn(&PrivateKeyDer<'_>) -> bool,
            ),
            (
                "RSA PRIVATE KEY",
                (|key: &PrivateKeyDer<'_>| matches!(key, PrivateKeyDer::Pkcs1(_)))
                    as fn(&PrivateKeyDer<'_>) -> bool,
            ),
        ] {
            let path = missing_path("key-label");
            // The parser classifies the PEM label; rustls validates key DER when building
            // the server configuration. These bytes are deliberately not a private key.
            let content = format!(
                "-----BEGIN {label}-----\nAQID\n-----END {label}-----\n{}",
                cert.cert.pem()
            );
            std::fs::write(&path, content).unwrap();
            let (_, key) = load_bundle(&path).unwrap();
            assert!(is_expected_variant(&key), "wrong key type for {label}");
        }
    }

    #[test]
    fn load_bundle_rejects_mixed_sec1_and_pkcs1_private_keys() {
        let path = missing_path("mixed-key-labels");
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let content = format!(
            "-----BEGIN EC PRIVATE KEY-----\nAQID\n-----END EC PRIVATE KEY-----\n\
             -----BEGIN RSA PRIVATE KEY-----\nAQID\n-----END RSA PRIVATE KEY-----\n{}",
            cert.cert.pem()
        );
        std::fs::write(&path, content).unwrap();
        let error = load_bundle(&path).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Multiple private keys found in bundle"),
            "unexpected rejection: {error}"
        );
    }

    #[test]
    fn load_bundle_garbage_fails() {
        let dir = std::env::temp_dir().join(format!("utils-tls-test-garbage-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let bundle_path = dir.join("garbage.pem");
        std::fs::write(&bundle_path, "not a pem file").unwrap();
        assert!(load_bundle(&bundle_path).is_err());
    }

    #[test]
    fn load_bundle_rejects_malformed_section_after_valid_material() {
        let path = missing_path("malformed-bundle");
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let content = format!(
            "{}{}-----BEGIN PRIVATE KEY-----\n!!!\n-----END PRIVATE KEY-----\n",
            cert.signing_key.serialize_pem(),
            cert.cert.pem()
        );
        std::fs::write(&path, content).unwrap();

        assert!(load_bundle(&path).is_err());
    }

    #[test]
    fn load_reqwest_ca_rejects_malformed_section_after_valid_certificate() {
        let path = missing_path("malformed-ca");
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let content = format!(
            "{}-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
            cert.cert.pem()
        );
        std::fs::write(&path, content).unwrap();

        assert!(load_reqwest_ca_from(&path).is_err());
        assert!(load_root_store(&path).is_err());
    }

    /// A replacement between initial load and watcher startup must reach the listener.
    #[tokio::test]
    async fn tls_watcher_loads_the_leaf_replaced_during_startup() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("utils-tls-watcher-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let bundle_path = dir.join("tls.bundle.pem");

        // Initial cert
        let first_cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let mut bundle1 = first_cert.signing_key.serialize_pem();
        bundle1.push_str(&first_cert.cert.pem());
        std::fs::write(&bundle_path, &bundle1).unwrap();

        let first_key = load_certified_key(&bundle_path).unwrap();
        let cert_key = Arc::new(RwLock::new(Arc::new(first_key)));

        // Start watcher with short interval
        let paths = TlsPaths {
            pem_bundle: bundle_path.clone(),
            extra_ca: None,
        };
        spawn_watcher(cert_key.clone(), paths, Duration::from_millis(100));

        // Update cert
        let updated_cert = rcgen::generate_simple_self_signed(vec!["updated".to_string()]).unwrap();
        let mut bundle2 = updated_cert.signing_key.serialize_pem();
        bundle2.push_str(&updated_cert.cert.pem());

        // The current-thread runtime cannot start the spawned watcher until the first await.
        let next = dir.join("next.pem");
        std::fs::write(&next, bundle2).unwrap();
        std::fs::rename(next, &bundle_path).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            while cert_key.read().unwrap().cert.first() != Some(updated_cert.cert.der()) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        std::fs::remove_dir_all(dir).unwrap();
        result.expect("the resolver must adopt the replacement leaf without a second rotation");
    }

    #[test]
    fn load_certified_key_refuses_the_key_of_another_certificate() {
        let path = missing_path("mismatch");
        let one = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let other = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        for (key, usable) in [(&one, true), (&other, false)] {
            let bundle = key.signing_key.serialize_pem() + &one.cert.pem();
            std::fs::write(&path, bundle).unwrap();
            assert_eq!(load_certified_key(&path).is_ok(), usable);
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn test_load_reqwest_ca() {
        let dir = std::env::temp_dir().join(format!("utils-tls-ca-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_path = dir.join("ca.pem");
        let cert = rcgen::generate_simple_self_signed(vec!["ca".to_string()]).unwrap();
        std::fs::write(&ca_path, cert.cert.pem()).unwrap();

        let cas = load_reqwest_ca_from(&ca_path).unwrap();
        assert!(!cas.is_empty());
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn test_load_reqwest_ca_from_bundle() {
        let dir = std::env::temp_dir().join(format!("utils-tls-ca-bundle-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let bundle_path = dir.join("bundle.pem");

        let ca = rcgen::generate_simple_self_signed(vec!["ca".to_string()]).unwrap();
        let leaf = rcgen::generate_simple_self_signed(vec!["leaf".to_string()]).unwrap();

        let mut bundle_content = String::new();
        bundle_content.push_str(&leaf.signing_key.serialize_pem()); // Private Key
        bundle_content.push_str(&leaf.cert.pem()); // Leaf Cert
        bundle_content.push_str(&ca.cert.pem()); // CA Cert

        std::fs::write(&bundle_path, &bundle_content).unwrap();

        let cas = load_reqwest_ca_from(&bundle_path).unwrap();
        assert_eq!(cas.len(), 2, "Expected 2 certs to be extracted from bundle");
    }
    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn test_bundle_extraction_details() {
        // Use the same process-wide provider as the service binaries.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("utils-tls-bundle-details-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let bundle_path = dir.join("full_bundle.pem");

        // 1. Generate 3 independent certs
        let root_key = KeyPair::generate().unwrap();
        let root_cert = CertificateParams::new(vec!["root".to_string()])
            .unwrap()
            .self_signed(&root_key)
            .unwrap();

        let int_key = KeyPair::generate().unwrap();
        let int_cert = CertificateParams::new(vec!["int".to_string()])
            .unwrap()
            .self_signed(&int_key)
            .unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = CertificateParams::new(vec!["leaf".to_string()])
            .unwrap()
            .self_signed(&leaf_key)
            .unwrap();

        // 2. Create a messy bundle: [Key, Leaf, Intermediate, Root]
        let mut bundle_content = String::new();
        bundle_content.push_str(&leaf_key.serialize_pem());
        bundle_content.push_str(&leaf_cert.pem());
        bundle_content.push_str(&int_cert.pem());
        bundle_content.push_str(&root_cert.pem());

        std::fs::write(&bundle_path, &bundle_content).unwrap();

        // 3. Count the PEM components the bundle contains
        let file = File::open(&bundle_path).unwrap();
        let mut reader = BufReader::new(file);
        let mut cert_count = 0;
        let mut key_count = 0;
        for item in <(SectionKind, Vec<u8>)>::pem_reader_iter(&mut reader) {
            let (kind, der) = item.unwrap();
            if kind == SectionKind::Certificate {
                cert_count += 1;
            } else if PrivateKeyDer::from_pem(kind, der).is_some() {
                key_count += 1;
            }
        }

        // 4. Verify extraction logic
        let cas = load_reqwest_ca_from(&bundle_path).expect("Should extract CAs from bundle");

        assert_eq!(cert_count, 3, "Expected 3 certs in bundle");
        assert_eq!(key_count, 1, "Expected 1 key in bundle");
        assert_eq!(
            cas.len(),
            3,
            "Expected all certs to be returned as CA candidates"
        );

        // Final sanity check: load_server_config_from should also handle this bundle
        let paths = TlsPaths::new(bundle_path, None);
        let server_config = load_server_config_from(&paths);
        assert!(
            server_config.is_ok(),
            "Server config should also accept this bundle"
        );
    }
    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn test_load_valid_cert_config() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("utils-tls-test-valid-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let bundle_path = dir.join("tls.bundle.pem");

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.signing_key.serialize_pem();

        // Write bundle: Key + Cert (order doesn't strictly matter for read_all, but usually key first or cert first)
        let mut bundle_content = String::new();
        bundle_content.push_str(&key_pem);
        bundle_content.push_str(&cert_pem);

        std::fs::write(&bundle_path, &bundle_content).unwrap();

        let paths = TlsPaths {
            pem_bundle: bundle_path,
            extra_ca: None,
        };

        let config = load_server_config_from(&paths);
        assert!(
            config.is_ok(),
            "Failed to load valid server config: {:?}",
            config.err()
        );
    }

    #[test]
    fn bind_dual_stack_listener_rebinds_after_completed_connection() -> Result<()> {
        let (first, _) = bind_dual_stack_listener(0)?;
        let port = first.local_addr()?.port();
        let client = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))?;
        let (accepted, _) = first.accept()?;
        // Closing the accepted socket first leaves the server side in TIME_WAIT.
        drop(accepted);
        drop(client);
        drop(first);

        let (replacement, _) = bind_dual_stack_listener(port)?;
        assert_eq!(replacement.local_addr()?.port(), port);
        Ok(())
    }

    #[test]
    fn bind_dual_stack_listener_rejects_port_held_by_active_listener() -> Result<()> {
        let (first, _) = bind_dual_stack_listener(0)?;
        let port = first.local_addr()?.port();
        assert!(bind_dual_stack_listener(port).is_err());
        drop(first);
        Ok(())
    }

    #[test]
    fn listen_addr_binds_only_the_named_address() -> Result<()> {
        // 127.0.0.2 is a loopback address too, so a wildcard listener would answer there.
        let (listener, display) = ListenAddr::new(Some(Ipv4Addr::LOCALHOST.into()), 0)?.bind()?;
        let port = listener.local_addr()?.port();
        assert_eq!(display, format!("127.0.0.1:{port}"));
        assert!(std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok());
        assert!(std::net::TcpStream::connect((Ipv4Addr::new(127, 0, 0, 2), port)).is_err());

        let (everywhere, _) = ListenAddr::new(None, 0)?.bind()?;
        let port = everywhere.local_addr()?.port();
        assert!(everywhere.local_addr()?.ip().is_unspecified());
        assert!(std::net::TcpStream::connect((Ipv4Addr::new(127, 0, 0, 2), port)).is_ok());
        Ok(())
    }

    #[test]
    fn listen_addr_has_no_fallback_and_refuses_unusable_addresses() -> Result<()> {
        // TEST-NET-1 is on no host.
        assert!(
            ListenAddr::new(Some("192.0.2.1".parse()?), 0)?
                .bind()
                .is_err()
        );
        for refused in ["224.0.0.1", "ff02::1", "255.255.255.255"] {
            assert!(
                ListenAddr::new(Some(refused.parse()?), 443).is_err(),
                "{refused}"
            );
        }
        Ok(())
    }

    #[test]
    fn permission_denied_ipv6_socket_uses_ipv4_fallback() {
        assert!(io_error_is_ipv6_unavailable(&io::Error::from(
            ErrorKind::PermissionDenied
        )));
        assert!(io_error_is_ipv6_unavailable(&io::Error::from_raw_os_error(
            1
        )));
        assert!(!io_error_is_ipv6_unavailable(&io::Error::from(
            ErrorKind::AddrInUse
        )));
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn bind_dual_stack_listener_reports_bound_family() {
        let (listener, display) = bind_dual_stack_listener(0).unwrap();
        let port = listener.local_addr().unwrap().port();

        match listener.local_addr().unwrap() {
            SocketAddr::V4(_) => assert_eq!(display, format!("0.0.0.0:{port}")),
            SocketAddr::V6(_) => assert_eq!(display, format!("[::]:{port}")),
        }
    }
}
