//! Snapshot signing. Each vault snapshot carries one signature per configured scheme.
use ed25519_dalek::{Signer, SigningKey as EdSigningKey, Verifier, VerifyingKey};
use p256::ecdsa::{signature::Signer as _, Signature as P256Signature, SigningKey as P256SigningKey};
use rand::rngs::OsRng;
use rsa::pkcs1v15::SigningKey as RsaPkcs1Signer;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::RsaPrivateKey;
use sha2::Sha256;

pub const SNAPSHOT_RSA_BITS: usize = 3072;

pub fn new_rsa() -> RsaPrivateKey {
    RsaPrivateKey::new(&mut OsRng, SNAPSHOT_RSA_BITS).expect("rsa keygen")
}

pub fn rsa_sign(key: RsaPrivateKey, msg: &[u8]) -> Vec<u8> {
    let signer = RsaPkcs1Signer::<Sha256>::new(key);
    signer.sign_with_rng(&mut OsRng, msg).to_vec()
}

pub fn new_ed() -> EdSigningKey {
    EdSigningKey::generate(&mut OsRng)
}

pub fn ed_sign(key: &EdSigningKey, msg: &[u8]) -> [u8; 64] {
    key.sign(msg).to_bytes()
}

pub fn ed_check(vk: &VerifyingKey, msg: &[u8], sig: &ed25519_dalek::Signature) -> bool {
    vk.verify(msg, sig).is_ok()
}

pub fn p256_sign(msg: &[u8]) -> P256Signature {
    let sk = P256SigningKey::random(&mut OsRng);
    sk.sign(msg)
}

pub fn ring_ed25519(pkcs8: &[u8]) -> ring::signature::Ed25519KeyPair {
    ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8).expect("bad pkcs8 document")
}
