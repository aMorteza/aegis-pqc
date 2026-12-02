use rsa::signature::{SignatureEncoding, Signer};

use crate::keys::{device_key, rsa_key, rsa_signer};

pub fn publish(msg: &[u8]) -> Vec<u8> {
    let signer = rsa_signer(rsa_key());
    signer.sign(msg).to_vec()
}

pub fn device_public() -> [u8; 32] {
    device_key().verifying_key().to_bytes()
}
