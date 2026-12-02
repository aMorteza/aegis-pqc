use aes::Aes128;
use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit as _, Nonce};
use ecb::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyInit};

type Aes128EcbEnc = ecb::Encryptor<Aes128>;

pub fn seal_legacy(key: &[u8; 16], data: &[u8]) -> Vec<u8> {
    Aes128EcbEnc::new(key.into()).encrypt_padded_vec_mut::<Pkcs7>(data)
}

pub fn seal(key: &[u8; 32], nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let c = Aes256Gcm::new(key.into());
    c.encrypt(Nonce::from_slice(nonce), data).expect("seal")
}
