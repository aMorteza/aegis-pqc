"""Tree-sitter / binding detection pass (aegis/ts_detect.py)."""
import pytest

from aegis import ts_detect
from aegis.scanner import scan_path

pytest.importorskip("tree_sitter_typescript")
P = ts_detect._parsers()


def hits(src, lang, tsx=False):
    return {ln: rule for ln, (rule, _w) in ts_detect.detect_text(src, lang, P, tsx).items()}


def test_go_aliases_and_ecdh_curves():
    src = ('package k\n\nimport (\n\tmd "crypto/md5"\n\t"crypto/ecdh"\n\t"crypto/rsa"\n\t"fmt"\n)\n\n'
           'func A(b []byte) { _ = md.Sum(b) }\n'
           'func B() { c := ecdh.X25519(); _ = c }\n'
           'func C() { k, _ := rsa.GenerateKey(nil, 3072); fmt.Println(k) }\n'
           'func D() { fmt.Println("rsa md5") }\n')
    h = hits(src, "Go")
    assert h[10] == "SHA1_MD5" and h[11] == "ECDH_X25519" and h[12] == "RSA_KEYGEN" and 13 not in h


def test_rust_use_lists_aliases_and_type_aliases():
    src = ('use rsa::{RsaPrivateKey as Key, Pkcs1v15Sign};\nuse ed25519_dalek::SigningKey;\n'
           'type Enc = ecb::Encryptor<aes::Aes128>;\nuse rcgen::CertificateParams;\n\n'
           'fn a() { let k = Key::new(&mut OsRng, 3072); }\nfn b() { let s = SigningKey::generate(&mut OsRng); }\n'
           'fn c() { let e = Enc::new(key.into()); }\nfn d(p: CertificateParams) {}\nfn e() { let p = CertificateParams::new(v); }\n')
    h = hits(src, "Rust")
    assert h[6] == "RSA_KEYGEN" and h[7] == "ED25519" and h[8] == "AES_WEAK_ECB" and h[3] == "AES_WEAK_ECB"
    assert 9 not in h  # X509 crate types count only at call sites
    assert h[10] == "X509"


def test_typescript_named_alias_namespace_constants_and_webcrypto():
    src = ('import { generateKeyPairSync as genPair, createHash } from "node:crypto";\n'
           'import * as nodeCrypto from "crypto";\nconst MODE = "AES-128-ECB";\n\n'
           'export const a = () => genPair("rsa", { modulusLength: 2048 });\n'
           'export const b = (x: Buffer) => nodeCrypto.createHash("md5").update(x);\n'
           'export const c = (k: Buffer) => nodeCrypto.createCipheriv(MODE.toLowerCase(), k, null);\n'
           'export const d = (x: Buffer) => createHash("sha256").update(x);\n'
           'export const e = () => crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);\n')
    h = hits(src, "TypeScript")
    assert h[5] == "RSA_KEYGEN" and h[6] == "SHA1_MD5" and h[7] == "AES_WEAK_ECB" and 8 not in h and h[9] == "ECDSA"


def test_java_getinstance_constants_and_types():
    src = ('import java.security.*;\nimport javax.crypto.Cipher;\nimport java.security.interfaces.RSAPublicKey;\n'
           'class K {\n  static final String LEGACY = "SHA-1";\n'
           '  byte[] h(byte[] b) throws Exception { return MessageDigest.getInstance(LEGACY).digest(b); }\n'
           '  Object x() throws Exception { return KeyAgreement.getInstance("XDH"); }\n'
           '  Object c() throws Exception { return Cipher.getInstance("AES"); }\n'
           '  Object g() throws Exception { return Cipher.getInstance("AES/GCM/NoPadding"); }\n'
           '  void r(RSAPublicKey k) {}\n}\n')
    h = hits(src, "Java")
    assert h[6] == "SHA1_MD5" and h[7] == "ECDH_X25519" and h[8] == "AES_WEAK_ECB" and 9 not in h and h[10] == "RSA_KEYGEN"


def test_python_aliases_hmac_and_ecb():
    src = ('from hashlib import md5 as _digest\nimport hmac\n'
           'from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\n'
           'from cryptography.hazmat.primitives.ciphers import modes\n\n'
           'def a(b): return _digest(b).hexdigest()\n'
           'def b(k, m): return hmac.new(k, m, "sha1").digest()\n'
           'def c(): return X25519PrivateKey.generate()\n'
           'def d(): return modes.ECB()\n'
           'def e(k, m): return hmac.new(k, m, "sha256").digest()\n')
    h = hits(src, "Python")
    assert h[6] == "SHA1_MD5" and h[7] == "SHA1_MD5" and h[8] == "ECDH_X25519" and h[9] == "AES_WEAK_ECB" and 10 not in h


def test_scan_skips_lines_with_findings_and_reports_status(tmp_path):
    (tmp_path / "a.go").write_text('package a\n\nimport "crypto/ed25519"\n\nfunc S(k ed25519.PrivateKey, m []byte) []byte '
                                   '{ return ed25519.Sign(k, m) }\n')
    inv = scan_path(str(tmp_path))
    assert inv["tree_sitter_pass"]["status"] == "ok"
    keys = [(f["line"], f["rule"]) for f in inv["findings"]]
    assert len(keys) == len(set(keys))  # at most one finding per rule and line
    assert not any(f.get("multi_rule") for f in inv["findings"])  # one rule here: nothing additional


def test_unavailable_tree_sitter_is_reported(tmp_path, monkeypatch):
    def boom():
        raise ImportError("no tree_sitter")
    monkeypatch.setattr(ts_detect, "_parsers", boom)
    (tmp_path / "a.go").write_text('package a\nimport "crypto/rsa"\n')
    (tmp_path / "b.py").write_text("from hashlib import md5 as d\nx = d(b'')\n")
    inv = scan_path(str(tmp_path))
    st = inv["tree_sitter_pass"]
    assert st["status"] == "unavailable" and "no tree_sitter" in st["error"] and st["languages"] == ["Python"]
    assert any(f["file"] == "b.py" and f["line"] == 2 for f in inv["findings"])
