#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::{Router, routing::get};
use axum_server::tls_rustls::RustlsConfig;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use service_utils::tls::{TlsPaths, load_reqwest_ca, load_server_config, set_runtime_paths};
use std::{fs, net::TcpListener, path::Path, sync::Arc, time::Duration};
use uuid::Uuid;

/// Publish a complete bundle with an atomic rename, as OpenBao Agent does.
fn replace_bundle(path: &Path, issuer: &CertifiedIssuer<'_, KeyPair>) -> Vec<u8> {
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&key, issuer)
        .unwrap();
    let staged = path.with_extension("next");
    fs::write(
        &staged,
        format!("{}{}{}", key.serialize_pem(), cert.pem(), issuer.pem()),
    )
    .unwrap();
    #[cfg(unix)]
    if let Ok(previous) = fs::metadata(path) {
        fs::File::open(&staged)
            .unwrap()
            .set_modified(previous.modified().unwrap())
            .unwrap();
    }
    fs::rename(staged, path).unwrap();
    cert.der().to_vec()
}

/// Create a new client for each connection so TLS session resumption cannot reuse an old leaf.
async fn served_leaf(url: &str, root: &reqwest::Certificate) -> Vec<u8> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .tls_certs_only([root.clone()])
        .tls_info(true)
        .build()
        .unwrap();
    let response = client
        .get(url)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .unwrap()
        .peer_certificate()
        .unwrap()
        .to_vec()
}

/// Both verified connections use the same listener and trust root across replacement.
#[tokio::test]
async fn tls_listener_serves_the_rotated_bundle() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let directory = std::env::temp_dir().join(format!("permesi-tls-lifecycle-{}", Uuid::new_v4()));
    fs::create_dir(&directory).unwrap();
    let bundle = directory.join("tls.bundle.pem");
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "test issuer");
    let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let root = reqwest::Certificate::from_der(issuer.der()).unwrap();

    let initial = replace_bundle(&bundle, &issuer);
    set_runtime_paths(TlsPaths::new(bundle.clone(), Some(bundle.clone())));
    let config = load_server_config().unwrap();
    assert!(config.alpn_protocols.contains(&b"h2".to_vec()));
    assert!(config.alpn_protocols.contains(&b"http/1.1".to_vec()));
    assert_eq!(load_reqwest_ca().unwrap().len(), 2);
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!(
        "https://localhost:{}/",
        listener.local_addr().unwrap().port()
    );
    let handle = axum_server::Handle::new();
    let server =
        axum_server::from_tcp_rustls(listener, RustlsConfig::from_config(Arc::new(config)))
            .unwrap()
            .handle(handle.clone());
    let task = tokio::spawn(
        server.serve(
            Router::new()
                .route("/", get(|| async { "ok" }))
                .into_make_service(),
        ),
    );
    assert_eq!(served_leaf(&url, &root).await, initial);

    let replacement = replace_bundle(&bundle, &issuer);
    let result = tokio::time::timeout(Duration::from_secs(4), async {
        while served_leaf(&url, &root).await != replacement {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    handle.shutdown();
    task.await.unwrap().unwrap();
    fs::remove_dir_all(directory).unwrap();
    result.expect("new verified connections must receive the replacement within four seconds");
}
