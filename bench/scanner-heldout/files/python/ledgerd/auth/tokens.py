import datetime as dt

import jwt as pyjwt
from jwt import PyJWKClient

ACCESS_ALG = "RS256"
PARTNER_ALGS = ["ES256", "ES384"]
ISSUER = "https://auth.ledgerd.internal"


def issue_access_token(signing_key, subject: str, scopes: list[str]) -> str:
    now = dt.datetime.now(dt.timezone.utc)
    claims = {"sub": subject, "scope": " ".join(scopes), "iss": ISSUER, "iat": now, "exp": now + dt.timedelta(minutes=15)}
    return pyjwt.encode(claims, signing_key, algorithm=ACCESS_ALG)


def verify_partner_token(token: str, jwks_url: str) -> dict:
    jwk_client = PyJWKClient(jwks_url)
    key = jwk_client.get_signing_key_from_jwt(token).key
    return pyjwt.decode(token, key, algorithms=PARTNER_ALGS, audience="ledgerd")


def peek_unverified(token: str) -> dict:
    return pyjwt.get_unverified_header(token)


def issue_internal_hmac(secret: str, subject: str) -> str:
    return pyjwt.encode({"sub": subject}, secret, algorithm="HS256")
