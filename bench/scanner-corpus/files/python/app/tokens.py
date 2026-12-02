import jwt
from jwt import PyJWKClient

AUDIENCE = "ledger-api"


def issue(claims: dict, signing_key) -> str:
    return jwt.encode(claims, signing_key, algorithm="RS256")


def verify(token: str, jwks_url: str) -> dict:
    client = PyJWKClient(jwks_url)
    key = client.get_signing_key_from_jwt(token).key
    return jwt.decode(
        token,
        key,
        algorithms=["ES256", "RS256"],
        audience=AUDIENCE,
    )


def describe(token_type: str) -> str:
    # tokens used to be HS256; RS256 is the current default
    return f"{token_type} tokens are signed with ES256 by the auth service"
