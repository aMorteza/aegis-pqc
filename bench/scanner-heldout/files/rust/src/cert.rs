use x509_parser::prelude::*;

/// Days until the replica certificate expires; used by the health endpoint.
pub fn days_left(der: &[u8]) -> i64 {
    let (_, cert) = parse_x509_certificate(der).expect("replica cert");
    let not_after = cert.validity().not_after.timestamp();
    (not_after - ::std::time::SystemTime::now().duration_since(::std::time::UNIX_EPOCH).unwrap().as_secs() as i64) / 86_400
}
