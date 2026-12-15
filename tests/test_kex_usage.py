"""Ed25519 and ECDSA-curve code used only for key agreement (ECIES-style ECDH) is HNDL, not TNFL."""
from aegis.scanner import scan_path

ECIES_HELPER = '''from Crypto.PublicKey.ECC import EccKey
from Crypto.Signature.eddsa import import_private_key as import_ed25519_private_key
from Crypto.Signature.eddsa import import_public_key as import_ed25519_public_key
from coincurve import PrivateKey


def ed25519_shared(sk, pk):
    shared_point = import_ed25519_public_key(pk).pointQ * import_ed25519_private_key(sk).d
    return EccKey(curve="ed25519", point=shared_point).export_key(format="raw")


def secp256k1_shared(sk, pk):
    return PrivateKey(sk).ecdh(pk)  # secp256k1
'''
SIGNER = '''from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def sign(msg):
    return Ed25519PrivateKey.generate().sign(msg)
'''
CLI = '''import argparse
p = argparse.ArgumentParser()
p.add_argument("-c", choices=["secp256k1", "x25519", "ed25519"], help="elliptic curve, default: secp256k1")
'''


def _scan(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    return scan_path(str(tmp_path))


def _by(inv, file):
    return [f for f in inv["findings"] if f["file"] == file and f["rule"] in ("ED25519", "ECDSA")]


def test_ecdh_only_file_is_key_agreement(tmp_path):
    inv = _scan(tmp_path, {"pkg/helper.py": ECIES_HELPER})
    fs = _by(inv, "pkg/helper.py")
    assert fs
    for f in fs:
        assert f["trust_now_forge_later"] is False and f["tnfl_horizon"] == "n/a"
        assert f["harvest_now_decrypt_later"] is True and f["category"] == "key-agreement"
        assert "ECDH" in f["algorithm"] and "ML-KEM-768" in f["replacement"]
    assert inv["tnfl_exposures"] == 0
    assert "Ed25519/ECDH" in inv["by_algorithm"] and "Ed25519" not in inv["by_algorithm"]


def test_signing_file_stays_tnfl(tmp_path):
    inv = _scan(tmp_path, {"pkg/helper.py": ECIES_HELPER, "pkg/signer.py": SIGNER})
    sig = _by(inv, "pkg/signer.py")
    assert sig and all(f["trust_now_forge_later"] and f["algorithm"] == "Ed25519" for f in sig)


def test_neutral_file_follows_repo_usage(tmp_path):
    inv = _scan(tmp_path, {"pkg/helper.py": ECIES_HELPER, "pkg/cli.py": CLI})
    assert all(not f["trust_now_forge_later"] for f in _by(inv, "pkg/cli.py"))


K1_SIGNER = '''from coincurve import PrivateKey


def sign(msg):  # secp256k1
    return PrivateKey().sign(msg)
'''


def test_neutral_file_stays_signature_when_repo_also_signs_with_that_curve(tmp_path):
    inv = _scan(tmp_path, {"pkg/helper.py": ECIES_HELPER, "pkg/k1.py": K1_SIGNER, "pkg/cli.py": CLI})
    cli = _by(inv, "pkg/cli.py")
    assert cli and all(f["trust_now_forge_later"] for f in cli)


ED_PLUS_X25519 = '''from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey


def load(raw):
    return Ed25519PrivateKey.from_private_bytes(raw)


def agree(raw, peer):
    priv = X25519PrivateKey.from_private_bytes(raw)
    shared_key = priv.exchange(X25519PublicKey.from_public_bytes(peer))
    return shared_key
'''


def test_x25519_exchange_does_not_flip_ed25519(tmp_path):
    # The ECDH here is X25519's; it says nothing about how the Ed25519 key is used.
    inv = _scan(tmp_path, {"pkg/keys.py": ED_PLUS_X25519})
    ed = _by(inv, "pkg/keys.py")
    assert ed and all(f["trust_now_forge_later"] and f["algorithm"] == "Ed25519" for f in ed)


def test_x25519_file_does_not_flip_neutral_ed25519_files(tmp_path):
    neutral = "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey\nKEY_TYPES = [Ed25519PublicKey]\n"
    inv = _scan(tmp_path, {"pkg/keys.py": ED_PLUS_X25519, "pkg/types.py": neutral})
    ed = [f for f in _by(inv, "pkg/types.py") if f["rule"] == "ED25519"]
    assert ed and all(f["trust_now_forge_later"] for f in ed)


def test_curve_specific_ecdh_still_counts_beside_x25519(tmp_path):
    inv = _scan(tmp_path, {"pkg/helper.py": ECIES_HELPER + "\nfrom nacl.public import PrivateKey as X25519Key  # x25519\n"})
    fs = _by(inv, "pkg/helper.py")
    assert fs and all(not f["trust_now_forge_later"] for f in fs)
