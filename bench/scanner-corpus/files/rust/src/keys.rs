//! Signing identities. The old `ring` RSA path was removed in 2024.
use ed25519_dalek::SigningKey;
use p256::ecdsa::{signature::Signer, Signature, SigningKey as P256Key};
use rand_core::OsRng;
use rsa::{pkcs1v15::SigningKey as RsaSigner, RsaPrivateKey};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey};

pub fn device_key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

pub fn rsa_key() -> RsaPrivateKey {
    RsaPrivateKey::new(&mut OsRng, 3072).expect("rsa keygen")
}

pub fn rsa_signer(k: RsaPrivateKey) -> RsaSigner<Sha256> {
    RsaSigner::<Sha256>::new(k)
}

pub fn p256_sign(k: &P256Key, msg: &[u8]) -> Signature {
    k.sign(msg)
}

pub fn agree(peer: &PublicKey) -> [u8; 32] {
    let secret = EphemeralSecret::random_from_rng(OsRng);
    secret.diffie_hellman(peer).to_bytes()
}
