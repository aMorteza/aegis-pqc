//! Replica-to-replica key agreement.
use ml_kem::{kem::Encapsulate, KemCore, MlKem768};
use rand::rngs::OsRng;
use ring::agreement;
use ring::rand::SystemRandom;
use x25519_dalek::{EphemeralSecret, PublicKey as XPublicKey};

pub fn dalek_shared(peer: [u8; 32]) -> ([u8; 32], [u8; 32]) {
    let secret = EphemeralSecret::random_from_rng(OsRng);
    let ours = XPublicKey::from(&secret);
    let shared = secret.diffie_hellman(&XPublicKey::from(peer));
    (*shared.as_bytes(), *ours.as_bytes())
}

pub fn ring_shared(peer: &[u8]) -> Vec<u8> {
    let rng = SystemRandom::new();
    let ours = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).unwrap();
    let peer_key = agreement::UnparsedPublicKey::new(&agreement::X25519, peer);
    agreement::agree_ephemeral(ours, &peer_key, |k| k.to_vec()).unwrap()
}

/// Post-quantum path used when both replicas advertise `kem=mlkem768`.
pub fn mlkem_encap(ek: &<MlKem768 as KemCore>::EncapsulationKey) -> (Vec<u8>, Vec<u8>) {
    let (ct, ss) = ek.encapsulate(&mut OsRng).unwrap();
    (ct.to_vec(), ss.to_vec())
}
