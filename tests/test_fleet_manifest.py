import re
import pytest
from aegis.fleet import manifest as m

K1 = "9f" * 32
FP_W = "a1" * 32
FP_O = "b2" * 32

SPEC = f'''
version = 1
fleet = "payments"

[defaults]
provider = "anthropic"
max_repos_per_run = 3

[[service]]
id = "token-issuer"
repo = "git@github.com:acme/token-issuer.git"
path = "."
language = "Python"
roles = ["signer"]
signer_ed25519_public_keys = ["{K1.upper()}"]
max_signature_lifetime = "24h"
external_verifiers = "none"
mode_config = {{ file = "deploy/values.yaml", key = "env.AEGIS_PQC_SIGNATURE_MODE" }}

[[service]]
id = "orders-api"
repo = "git@github.com:acme/orders-api.git"
language = "Python"
roles = ["verifier"]
peer_keys_config = {{ file = "deploy/peer-keys.json" }}

[[trust]]
verifier = "orders-api"
signer = "token-issuer"

[ledger]
writers = ["{FP_W}"]
operators = ["{FP_O}"]
'''


def write(tmp_path, text):
    p = tmp_path / "aegis-fleet.toml"
    p.write_text(text)
    return str(p)


def load(tmp_path, text):
    return m.load(write(tmp_path, text))


def test_loads_spec_example(tmp_path):
    f = load(tmp_path, SPEC)
    assert f.version == 1 and f.name == "payments"
    assert f.defaults == {"provider": "anthropic", "max_repos_per_run": 3}
    s = f.services["token-issuer"]
    assert s.repo.endswith("token-issuer.git") and s.path == "." and s.language == "Python"
    assert s.roles == frozenset({"signer"})
    assert s.signer_ed25519_public_keys == (K1,)
    assert s.max_signature_lifetime_s == 86400
    assert s.external_verifiers == "none" and s.self_verifies is True
    assert s.mode_config == {"file": "deploy/values.yaml", "key": "env.AEGIS_PQC_SIGNATURE_MODE"}
    assert s.peer_keys_config is None
    o = f.services["orders-api"]
    assert o.roles == frozenset({"verifier"}) and o.path == "." and o.external_verifiers == "none"
    assert o.peer_keys_config == {"file": "deploy/peer-keys.json"} and o.mode_config is None
    assert f.trust == (m.Trust(verifier="orders-api", signer="token-issuer"),)
    assert f.ledger == {"writers": [FP_W], "operators": [FP_O]}


def test_defaults_max_repos_default(tmp_path):
    t = SPEC.replace("max_repos_per_run = 3", "")
    assert load(tmp_path, t).defaults["max_repos_per_run"] == 5
    t = SPEC.replace("[defaults]", "").replace('provider = "anthropic"', "").replace("max_repos_per_run = 3", "")
    assert load(tmp_path, t).defaults == {"max_repos_per_run": 5}


@pytest.mark.parametrize("old,new,key", [
    ('version = 1', 'version = 1\nbogus = 1', "bogus"),
    ('[defaults]', '[defaults]\nbogus = 1', "bogus"),
    ('path = "."', 'path = "."\nbogus = 1', "bogus"),
    ('verifier = "orders-api"', 'verifier = "orders-api"\nbogus = 1', "bogus"),
    ('[ledger]', '[ledger]\nbogus = 1', "bogus"),
    ('{ file = "deploy/values.yaml",', '{ extra = 1, file = "deploy/values.yaml",', "extra"),
])
def test_unknown_key_rejected(tmp_path, old, new, key):
    with pytest.raises(m.ManifestError, match=key):
        load(tmp_path, SPEC.replace(old, new, 1))


def test_trust_roles_checked(tmp_path):
    with pytest.raises(m.ManifestError, match="ghost"):
        load(tmp_path, SPEC.replace('signer = "token-issuer"', 'signer = "ghost"'))
    with pytest.raises(m.ManifestError, match="verifier"):
        load(tmp_path, SPEC.replace('verifier = "orders-api"', 'verifier = "token-issuer"'))
    with pytest.raises(m.ManifestError, match="signer"):
        load(tmp_path, SPEC.replace('signer = "token-issuer"', 'signer = "orders-api"'))


def test_duplicate_service_id_rejected(tmp_path):
    with pytest.raises(m.ManifestError, match="duplicate"):
        load(tmp_path, SPEC.replace('id = "orders-api"', 'id = "token-issuer"'))


def test_signer_needs_keys_and_lifetime(tmp_path):
    with pytest.raises(m.ManifestError, match="signer_ed25519_public_keys"):
        load(tmp_path, SPEC.replace(f'signer_ed25519_public_keys = ["{K1.upper()}"]', ""))
    with pytest.raises(m.ManifestError, match="signer_ed25519_public_keys"):
        load(tmp_path, SPEC.replace(f'["{K1.upper()}"]', "[]"))
    with pytest.raises(m.ManifestError, match="max_signature_lifetime"):
        load(tmp_path, SPEC.replace('max_signature_lifetime = "24h"', ""))


def test_self_verifies_default(tmp_path):
    assert load(tmp_path, SPEC).services["token-issuer"].self_verifies is True
    t = SPEC.replace('external_verifiers = "none"', 'external_verifiers = "none"\nself_verifies = false')
    assert load(tmp_path, t).services["token-issuer"].self_verifies is False
    t = SPEC.replace('roles = ["verifier"]', 'roles = ["verifier"]\nself_verifies = true')
    with pytest.raises(m.ManifestError, match="self_verifies"):
        load(tmp_path, t)


@pytest.mark.parametrize("bad", ["abc", "zz" * 32, "9f" * 31, "9f" * 33, "9f" * 32 + "\\n", ""])
def test_bad_public_key_rejected(tmp_path, bad):
    with pytest.raises(m.ManifestError, match="signer_ed25519_public_keys"):
        load(tmp_path, SPEC.replace(K1.upper(), bad))


@pytest.mark.parametrize("old,new,match", [
    ('language = "Python"\nroles = ["verifier"]', 'roles = ["verifier"]', "language"),
    ('roles = ["verifier"]', 'roles = []', "roles"),
    ('roles = ["verifier"]', 'roles = ["admin"]', "roles"),
    ('external_verifiers = "none"', 'external_verifiers = "maybe"', "external_verifiers"),
    ('mode_config = { file = "deploy/values.yaml", key', 'mode_config = { file = "deploy/values.yaml", nokey', "mode_config"),
    ('{ file = "deploy/peer-keys.json" }', '{ file = "x", key = "y" }', "peer_keys_config"),
    ('provider = "anthropic"', 'provider = "nope"', "provider"),
    ('max_repos_per_run = 3', 'max_repos_per_run = 0', "max_repos_per_run"),
    ('max_repos_per_run = 3', 'max_repos_per_run = true', "max_repos_per_run"),
    ('version = 1', 'version = 2', "version"),
    (f'operators = ["{FP_O}"]', 'operators = []', "operators"),
    (f'writers = ["{FP_W}"]', 'writers = ["xyz"]', "writers"),
    (f'writers = ["{FP_W}"]', f'writers = ["{FP_W.upper()}"]', "writers"),
])
def test_invalid_values_rejected(tmp_path, old, new, match):
    assert old in SPEC
    with pytest.raises(m.ManifestError, match=match):
        load(tmp_path, SPEC.replace(old, new, 1))


def test_signer_cannot_have_peer_keys_config(tmp_path):
    t = SPEC.replace('external_verifiers = "none"',
                     'external_verifiers = "none"\npeer_keys_config = { file = "p.json" }')
    with pytest.raises(m.ManifestError, match="peer_keys_config"):
        load(tmp_path, t)


def test_dual_role_service(tmp_path):
    t = SPEC.replace('roles = ["signer"]', 'roles = ["signer", "verifier"]')
    s = load(tmp_path, t).services["token-issuer"]
    assert s.roles == frozenset({"signer", "verifier"})


def test_ledger_required(tmp_path):
    t = SPEC[:SPEC.index("[ledger]")]
    with pytest.raises(m.ManifestError, match="ledger"):
        load(tmp_path, t)


def test_invalid_toml_and_missing_file(tmp_path):
    with pytest.raises(m.ManifestError):
        load(tmp_path, "version = ")
    with pytest.raises(m.ManifestError):
        m.load(str(tmp_path / "nope.toml"))


def test_parse_duration():
    assert m.parse_duration("24h") == 86400
    assert m.parse_duration("30m") == 1800
    assert m.parse_duration("7d") == 604800
    assert m.parse_duration("45s") == 45
    for bad in ["1w", "", "h", "-1h", "1.5h", " 1h", "1h\n", "0h"]:
        with pytest.raises(m.ManifestError):
            m.parse_duration(bad)


def test_ledger_table_sha3_order_independent(tmp_path):
    a = FP_W
    b = "c3" * 32
    f1 = load(tmp_path, SPEC.replace(f'["{FP_W}"]', f'["{a}", "{b}"]'))
    f2 = load(tmp_path, SPEC.replace(f'["{FP_W}"]', f'["{b}", "{a}"]'))
    h = m.ledger_table_sha3(f1)
    assert h == m.ledger_table_sha3(f2) and re.fullmatch(r"[0-9a-f]{64}", h)
    f3 = load(tmp_path, SPEC)
    assert m.ledger_table_sha3(f3) != h


@pytest.mark.parametrize("bad", ["a/b", "a b", "a..b", "-a", ".a", "A", "", "a" * 64, "a\\nb"])
def test_bad_service_id_rejected(tmp_path, bad):
    with pytest.raises(m.ManifestError, match="id"):
        load(tmp_path, SPEC.replace('id = "orders-api"', f'id = "{bad}"').replace(
            'verifier = "orders-api"', 'verifier = "x"'))


def test_good_service_id(tmp_path):
    t = SPEC.replace("orders-api", "o.r_d-1" + "x" * 56)
    assert len(next(iter(load(tmp_path, t).services))) >= 0


def test_duplicates_rejected(tmp_path):
    with pytest.raises(m.ManifestError, match="duplicate"):
        load(tmp_path, SPEC.replace(f'["{FP_W}"]', f'["{FP_W}", "{FP_W}"]'))
    with pytest.raises(m.ManifestError, match="duplicate"):
        load(tmp_path, SPEC.replace(f'["{FP_O}"]', f'["{FP_O}", "{FP_O}"]'))
    with pytest.raises(m.ManifestError, match="duplicate"):
        load(tmp_path, SPEC.replace(f'["{K1.upper()}"]', f'["{K1.upper()}", "{K1}"]'))
    edge = '[[trust]]\nverifier = "orders-api"\nsigner = "token-issuer"\n'
    with pytest.raises(m.ManifestError, match="duplicate"):
        load(tmp_path, SPEC.replace(edge, edge + "\n" + edge))


def test_trust_self_edge_rejected(tmp_path):
    t = SPEC.replace('roles = ["signer"]', 'roles = ["signer", "verifier"]').replace(
        'verifier = "orders-api"', 'verifier = "token-issuer"')
    with pytest.raises(m.ManifestError, match="self-edge"):
        load(tmp_path, t)
