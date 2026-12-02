use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};

#[derive(serde::Serialize, serde::Deserialize)]
pub struct Claims {
    pub sub: String,
    pub aud: String,
    pub exp: u64,
}

pub fn issue(claims: &Claims, pem: &[u8]) -> String {
    let key = EncodingKey::from_rsa_pem(pem).expect("pem");
    encode(&Header::new(Algorithm::RS256), claims, &key).expect("encode")
}

pub fn check(token: &str, pem: &[u8]) -> Claims {
    let mut v = Validation::new(Algorithm::ES256);
    v.set_audience(&["ledger"]);
    decode::<Claims>(token, &DecodingKey::from_ec_pem(pem).expect("pem"), &v).expect("decode").claims
}
