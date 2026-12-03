//! Hidden acceptance tests (never shown to the model). Public API only.
use ed25519_dalek::{Signer, SigningKey};
use token_service::TokenService;

const ML_DSA_65_SIG_LEN: usize = 3309;

#[test]
fn aegis_acceptance_hybrid() {
    let seed = [42u8; 32];
    let s = TokenService::from_seed(seed);
    let classical = SigningKey::from_bytes(&seed);
    assert_eq!(s.public_key_bytes(), classical.verifying_key().to_bytes(), "Ed25519 public key changed");
    let msg = br#"{"sub":"acceptance","n":7}"#;
    let sig = s.sign(msg);
    assert!(sig.len() >= 64 + ML_DSA_65_SIG_LEN, "signature too short to carry ML-DSA-65: {}", sig.len());
    assert!(s.verify(msg, &sig), "valid token rejected");
    for i in (0..sig.len()).step_by(7) {
        let mut bad = sig.clone();
        bad[i] ^= 0x80;
        assert!(!s.verify(msg, &bad), "flipped byte {i} accepted");
    }
    assert!(!s.verify(msg, &classical.sign(msg).to_bytes()), "classical-only signature accepted");
    assert!(!s.verify(msg, &sig[..sig.len() - 1]), "truncated token accepted");
    let mut long = sig.clone();
    long.push(0);
    assert!(!s.verify(msg, &long), "token with trailing byte accepted");
}
