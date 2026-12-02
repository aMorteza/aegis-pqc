use ed25519_dalek::{Signer, SigningKey, Verifier};

#[test]
fn ed25519_roundtrip() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let sig = sk.sign(b"m");
    assert!(sk.verifying_key().verify(b"m", &sig).is_ok());
}
