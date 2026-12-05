"""Token service built on auth.signer."""
import base64, json


def issue(signer, claims: dict) -> str:
    body = json.dumps(claims, sort_keys=True).encode()
    return base64.urlsafe_b64encode(body).decode() + "." + base64.urlsafe_b64encode(signer.sign(body)).decode()


def check(signer, token: str):
    b, s = token.split(".")
    body, sig = base64.urlsafe_b64decode(b), base64.urlsafe_b64decode(s)
    return json.loads(body) if signer.verify(body, sig) else None
