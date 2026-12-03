//! Readers for the v1 on-disk format (2019). Do not use for new data.
use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncryptMut, KeyInit};
use aes::Aes128;
use md5::{Digest as _, Md5};
use openssl::dh::Dh;
use openssl::dsa::Dsa;
use openssl::symm::{decrypt, Cipher};
use sha1::Sha1;
use sha2::Sha256;

type Aes128EcbEnc = ecb::Encryptor<Aes128>;

pub fn v1_decrypt_blocks(key: &[u8; 16], data: &mut [u8]) {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    for chunk in data.chunks_exact_mut(16) {
        cipher.decrypt_block(GenericArray::from_mut_slice(chunk));
    }
}

pub fn v1_encrypt_index(key: &[u8; 16], block: &mut [u8; 16]) {
    Aes128EcbEnc::new(key.into()).encrypt_block_mut(block.into());
}

pub fn v1_decrypt_openssl(key: &[u8], data: &[u8]) -> Vec<u8> {
    decrypt(Cipher::aes_128_ecb(), key, None, data).expect("v1 blob")
}

pub fn v1_object_id(bytes: &[u8]) -> Vec<u8> {
    let mut h = Sha1::new();
    h.update(bytes);
    h.finalize().to_vec()
}

pub fn v1_chunk_tag(bytes: &[u8]) -> Vec<u8> {
    Md5::digest(bytes).to_vec()
}

pub fn v2_chunk_tag(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

pub fn v1_legacy_digest(bytes: &[u8]) -> ring::digest::Digest {
    ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, bytes)
}

pub fn v1_dh_group() -> Dh<openssl::pkey::Params> {
    Dh::get_2048_256().expect("rfc5114 group")
}

pub fn v1_archive_signer() -> Dsa<openssl::pkey::Private> {
    Dsa::generate(2048).expect("dsa keygen")
}
