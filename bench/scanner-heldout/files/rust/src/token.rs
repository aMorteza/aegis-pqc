use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

const REPLICA_ALG: Algorithm = Algorithm::ES256;

#[derive(Serialize, Deserialize)]
pub struct ReplicaClaims {
    pub sub: String,
    pub exp: usize,
}

pub fn mint(pem: &[u8], claims: &ReplicaClaims) -> String {
    let key = EncodingKey::from_rsa_pem(pem).expect("signing key");
    encode(&Header::new(Algorithm::RS256), claims, &key).unwrap()
}

pub fn check(pem: &[u8], token: &str) -> Option<ReplicaClaims> {
    let key = DecodingKey::from_ec_pem(pem).ok()?;
    decode::<ReplicaClaims>(token, &key, &Validation::new(REPLICA_ALG)).ok().map(|d| d.claims)
}
