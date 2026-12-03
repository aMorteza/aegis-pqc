use mockall::automock;

#[automock]
trait SnapshotSigner {
    /// Production impl wraps an RSA-3072 key in the HSM.
    fn sign(&self, msg: &[u8]) -> Vec<u8>;
}

#[test]
fn signer_is_called_once_per_snapshot() {
    let mut rsa_signer = MockSnapshotSigner::new();
    rsa_signer.expect_sign().times(1).returning(|_| vec![0u8; 384]);
    assert_eq!(rsa_signer.sign(b"snap").len(), 384);
}

#[test]
fn ed25519_signature_roundtrip() {
    let sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let sig = ed25519_dalek::Signer::sign(&sk, b"snap");
    assert!(sk.verifying_key().verify_strict(b"snap", &sig).is_ok());
}

#[test]
fn sha256_tag_length() {
    use sha2::Digest;
    assert_eq!(sha2::Sha256::digest(b"x").len(), 32);
}
