"""Shallow call context on confirmed findings, and its use in the blast radius (P2 item 10)."""
from aegis.mapper import map_dependencies
from aegis.scanner import scan_path

IMP = "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
SIGNER = IMP + '''

class Signer:
    def __init__(self):
        self.sk = Ed25519PrivateKey.generate()

    def sign(self, m):
        return self.sk.sign(m)


def make_key():
    return Ed25519PrivateKey.generate()


def rotate():
    # make_key() in a comment is not a call
    return make_key(), "make_key()"
'''
USER = '''from .signer import Signer, make_key


def issue(claims):
    return Signer().sign(claims)


def bootstrap():
    k = make_key()
    return k
'''


def _scan(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return scan_path(str(tmp_path))


def test_containing_function_and_same_file_and_same_module_callers(tmp_path):
    inv = _scan(tmp_path, {"auth/signer.py": SIGNER, "auth/tokens.py": USER, "other/x.py": "def f():\n    return make_key()\n"})
    by = {(f["file"], f["line"]): f for f in inv["findings"]}
    mk = by[("auth/signer.py", 13)]["call_context"]
    assert mk["function"] == "make_key"
    assert mk["same_file_callers"] == ["rotate"]                  # the comment and the string do not count
    assert mk["same_module_callers"] == ["auth/tokens.py::bootstrap"]  # other/ is another module
    assert mk["fan_in"] == 2
    ctor = by[("auth/signer.py", 6)]["call_context"]
    assert ctor["function"] == "Signer.__init__" and ctor["same_module_callers"] == ["auth/tokens.py::issue"]


def test_module_level_unconfirmed_and_unlexed_findings_get_none(tmp_path):
    inv = _scan(tmp_path, {"a/s.py": SIGNER + "\n# Ed25519 note\n", "a/r.rb": "require 'openssl'\nk = OpenSSL::PKey::RSA.new(2048)\n"})
    for f in inv["findings"]:
        if f["symbol"] == "<module>" or f["confidence"] < inv["confidence_threshold"] or f["file"].endswith(".rb"):
            assert "call_context" not in f, f


def test_go_receiver_method_callers(tmp_path):
    go = ('package k\n\nimport "crypto/ed25519"\n\ntype S struct{ k ed25519.PrivateKey }\n\n'
          'func (s *S) Sign(m []byte) []byte {\n\treturn ed25519.Sign(s.k, m)\n}\n\n'
          'func Issue(s *S) []byte {\n\treturn s.Sign([]byte("x"))\n}\n')
    inv = _scan(tmp_path, {"k/k.go": go})
    cc = next(f["call_context"] for f in inv["findings"] if f["line"] == 8)
    assert cc["function"] == "S.Sign" and cc["same_file_callers"] == ["Issue"]


def test_blast_radius_counts_callers(tmp_path):
    lone = _scan(tmp_path / "a", {"auth/signer.py": SIGNER})
    used = _scan(tmp_path / "b", {"auth/signer.py": SIGNER, "auth/tokens.py": USER})
    m_lone = map_dependencies(lone)["modules"][0]
    m_used = map_dependencies(used)["modules"][0]
    assert m_used["call_fan_in"] > m_lone["call_fan_in"]
    assert m_used["blast_radius_score"] - m_lone["blast_radius_score"] == 2 * (m_used["call_fan_in"] - m_lone["call_fan_in"])
