use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

pub fn client(roots: RootCertStore) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

pub fn log_ready() {
    log::debug!("rustls client config ready");
}

pub fn server(chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> ServerConfig {
    ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("server cert")
}

// TLS 1.2 fallback was removed after the 2025 audit.
pub fn parse_leaf(der: &[u8]) -> String {
    let (_, cert) = x509_parser::parse_x509_certificate(der).expect("leaf");
    cert.subject().to_string()
}
