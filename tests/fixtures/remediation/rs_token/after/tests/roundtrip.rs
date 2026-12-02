use token_service::TokenService;

#[test]
fn roundtrip() {
    let s = TokenService::from_seed([7u8; 32]);
    let sig = s.sign(b"hello");
    assert!(s.verify(b"hello", &sig), "valid token rejected");
    assert!(!s.verify(b"other", &sig), "token accepted for another payload");
    assert_eq!(s.public_key_bytes().len(), 32);
}
