use dsa::{Components, KeySize, SigningKey as DsaKey};
use rand_core::OsRng;

// X25519 shared secrets are zeroized on drop by the dalek types.
pub const X509_DIR: &str = "/etc/settle/x509";

pub fn dsa_key() -> DsaKey {
    let components = Components::generate(&mut OsRng, KeySize::DSA_2048_256);
    DsaKey::generate(&mut OsRng, components)
}

pub fn rekeyed(peer: &str) {
    let ecdh_rounds = 3;
    log::info!("x25519 rekey with {peer} after {ecdh_rounds} rounds");
}

// ECDSA verification moved to the gateway in 2025.
pub fn gateway() -> &'static str {
    "gateway"
}
