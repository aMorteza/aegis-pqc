use ed25519_dalek::{Signer, SigningKey};
use token_service::TokenService;

fn corpus() -> Vec<Vec<u8>> {
    vec![b"".to_vec(), b"hello".to_vec(), b"{\"sub\":\"alice\"}".to_vec(), vec![0xab; 300]]
}

fn flip(sig: &[u8], i: usize) -> Vec<u8> {
    let mut out = sig.to_vec();
    out[i] ^= 1;
    out
}

#[test]
fn hybrid_equivalence_and_tamper() {
    let s = TokenService::from_seed([9u8; 32]);
    for m in corpus() {
        let sig = s.sign(&m);
        assert!(s.verify(&m, &sig), "valid token rejected");
        let mut other = m.clone();
        other.push(b'x');
        assert!(!s.verify(&other, &sig), "token accepted for another payload");
        for i in [0, 13, 14, 14 + 63, 14 + 64, sig.len() - 1] {
            assert!(!s.verify(&m, &flip(&sig, i)), "tampered byte {i} accepted");
        }
        for n in [0, 13, 14, 14 + 10, 14 + 64, sig.len() - 1] {
            assert!(!s.verify(&m, &sig[..n]), "truncated token ({n} bytes) accepted");
        }
        let mut long = sig.clone();
        long.push(0);
        assert!(!s.verify(&m, &long), "token with trailing byte accepted");
    }
}

#[test]
fn classical_only_signature_rejected() {
    let s = TokenService::from_seed([9u8; 32]);
    let classical = SigningKey::from_bytes(&[9u8; 32]);
    for m in corpus() {
        assert!(!s.verify(&m, &classical.sign(&m).to_bytes()), "classical-only signature accepted");
    }
}
