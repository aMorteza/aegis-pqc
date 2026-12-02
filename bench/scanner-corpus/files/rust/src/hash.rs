use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub fn legacy_digest(b: &[u8]) -> Vec<u8> {
    Md5::digest(b).to_vec()
}

pub fn object_id(b: &[u8]) -> Vec<u8> {
    let mut h = Sha1::new();
    h.update(b);
    h.finalize().to_vec()
}

// md5 is kept only to read v1 archives.
pub fn fingerprint(b: &[u8]) -> Vec<u8> {
    Sha256::digest(b).to_vec()
}
