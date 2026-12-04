"""Additional findings on multi-rule lines, ID stability, and the C/C++/C# binding pass (aegis/ts_detect.py)."""
import pytest

from aegis import ts_detect
from aegis.scanner import scan_path

pytest.importorskip("tree_sitter_c_sharp")
pytest.importorskip("tree_sitter_cpp")
pytest.importorskip("tree_sitter_c")
P = ts_detect._parsers()


def rules_by_line(src, lang, env=None):
    ctx = ts_detect.detect(src, lang, P, env=env)
    return {ln: {r for r, _w, _k in v} for ln, v in ctx.all.items()}


def by_line(inv, file):
    out = {}
    for f in inv["findings"]:
        if f["file"] == file:
            out.setdefault(f["line"], {})[f["rule"]] = f
    return out


# ------------------------------------------------------------------------------------------------ multi-rule lines
def test_sha1withrsa_is_rsa_and_sha1(tmp_path):
    (tmp_path / "K.java").write_text('import java.security.Signature;\nclass K {\n  Object s() throws Exception {\n'
                                     '    return Signature.getInstance("SHA1withRSA");\n  }\n}\n')
    got = by_line(scan_path(str(tmp_path)), "K.java")[4]
    assert set(got) == {"RSA_KEYGEN", "SHA1_MD5"}
    assert got["SHA1_MD5"]["multi_rule"] and not got["RSA_KEYGEN"].get("multi_rule")
    assert all(f["confidence"] >= 0.8 for f in got.values())
    assert not any(k.startswith("_") for f in got.values() for k in f)  # internal markers never leak


def test_rsa_ecb_cipher_adds_no_aes_finding(tmp_path):
    (tmp_path / "C.java").write_text('import javax.crypto.Cipher;\nclass C {\n  Object c() throws Exception {\n'
                                     '    return Cipher.getInstance("RSA/ECB/PKCS1Padding");\n  }\n}\n')
    assert set(by_line(scan_path(str(tmp_path)), "C.java")[4]) == {"RSA_KEYGEN"}


def test_additional_rule_on_a_line_with_a_regex_finding(tmp_path):
    (tmp_path / "I.java").write_text('import java.security.KeyFactory;\nimport java.security.spec.X509EncodedKeySpec;\n'
                                     'class I {\n  Object p(byte[] d) throws Exception {\n'
                                     '    return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(d));\n'
                                     '  }\n}\n')
    got = by_line(scan_path(str(tmp_path)), "I.java")[5]
    assert set(got) == {"X509", "ECDSA"} and got["ECDSA"]["multi_rule"] and not got["X509"].get("multi_rule")


def test_import_lines_and_type_mentions_add_nothing(tmp_path):
    (tmp_path / "a.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa, ec\n")
    assert set(by_line(scan_path(str(tmp_path)), "a.py")[1]) == {"RSA_KEYGEN"}


# ------------------------------------------------------------------------------------------------ ID stability
JAVA_TWIN = ('import java.security.Signature;\nclass S {\n  void f() throws Exception {\n'
             '    Signature a = Signature.getInstance("SHA1withRSA");\n'
             '    Signature a = Signature.getInstance("SHA1withRSA"); // SHA1\n  }\n}\n')
C_TWIN = ('#include <openssl/rsa.h>\nint f(RSA *k, BIGNUM *e) {\n    int r = RSA_generate_key_ex(k, 2048, e, 0);\n'
          '    int r = RSA_generate_key_ex(k, 2048, e, 0); /* RSA */\n    return r;\n}\n')


def test_new_findings_never_shift_existing_ids(tmp_path, monkeypatch):
    """Line 4 and line 5 (Java) / 3 and 4 (C) have the same code text in the same function, so they share an
    ordinal key. The old scanner found only the second line's regex finding (ordinal 0). The new finding on the
    first line must be numbered after it, not before."""
    (tmp_path / "S.java").write_text(JAVA_TWIN)
    (tmp_path / "f.c").write_text(C_TWIN)
    new = scan_path(str(tmp_path))
    real = ts_detect.ts_pass

    def old_pass(root, cache, existing, meta, langs):  # the scanner before this change
        out, st = real(root, cache, existing, meta, langs)
        return [f for f in out if not f.get("multi_rule") and f["language"] not in ("C", "C++", "C/C++ header", "C#")], st

    monkeypatch.setattr(ts_detect, "ts_pass", old_pass)
    old = scan_path(str(tmp_path))
    old_ids, new_ids = {f["id"] for f in old["findings"]}, {f["id"] for f in new["findings"]}
    assert old_ids <= new_ids and len(new_ids) > len(old_ids)
    j = by_line(new, "S.java")
    assert j[4]["SHA1_MD5"]["multi_rule"] and j[5]["SHA1_MD5"]["id"] in old_ids
    c = by_line(new, "f.c")
    assert c[3]["RSA_KEYGEN"]["source"] == "ast" and c[4]["RSA_KEYGEN"]["id"] in old_ids


# ------------------------------------------------------------------------------------------------ C / C++
def test_c_openssl_catalog_and_selectors():
    src = ('#include <openssl/evp.h>\n#define LEGACY "sha1"\n'
           'void f(EVP_PKEY *p, RSA *r) {\n'
           '  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);\n'
           '  const EVP_MD *m = EVP_get_digestbyname(LEGACY);\n'
           '  RSA_sign(NID_sha1, d, 20, s, &n, r);\n'
           '  EVP_EncryptInit_ex(x, EVP_aes_128_ecb(), NULL, k, NULL);\n'
           '  EVP_DigestSignInit(x, NULL, EVP_sha256(), NULL, p);\n'
           '  SSL_CTX *t = SSL_CTX_new(SSLv23_client_method());\n'
           '  X509_free(cert);\n'
           '  EVP_PKEY *q = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");\n'
           '}\n')
    h = rules_by_line(src, "C")
    assert h[4] == {"ECDSA"} and h[5] == {"SHA1_MD5"} and h[6] == {"RSA_KEYGEN", "SHA1_MD5"}
    assert h[7] == {"AES_WEAK_ECB"} and 8 not in h and h[9] == {"TLS_CLASSICAL"} and h[10] == {"X509"}
    assert h[11] == {"ECDH_X25519"} and h[3] == {"RSA_KEYGEN"}


def test_c_requires_the_library_include():
    src = 'int f(void) { return RSA_generate_key_ex(0, 0, 0, 0) + EVP_md5() + crypto_sign_keypair(0, 0); }\n'
    assert rules_by_line(src, "C") == {}


def test_c_sodium_calls_but_not_sizes_or_symmetric_boxes():
    src = ('#include <sodium.h>\nunsigned char sig[crypto_sign_BYTES];\nvoid f(void) {\n'
           '  crypto_sign_detached(sig, 0, m, n, sk);\n  crypto_box_easy(c, m, n, nonce, pk, sk);\n'
           '  crypto_secretbox_easy(c, m, n, nonce, k);\n  size_t z = crypto_sign_bytes();\n'
           '  crypto_scalarmult_base(q, n);\n}\n')
    h = rules_by_line(src, "C")
    assert h == {4: {"ED25519"}, 5: {"ECDH_X25519"}, 8: {"ECDH_X25519"}}


def test_cpp_global_qualified_calls_and_vexing_parse():
    src = ('#include <memory>\n#include <openssl/evp.h>\nvoid f() {\n  auto *r = ::RSA_new();\n'
           '  std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> c(\n'
           '      EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr), EVP_PKEY_CTX_free);\n'
           '  bool ok = legacy::RSA_sign_blob(b);\n  ::MD5(d, n, out);\n}\n')
    h = rules_by_line(src, "C++")
    assert h[4] == {"RSA_KEYGEN"} and h[6] == {"ED25519"} and 7 not in h and h[8] == {"SHA1_MD5"}


def test_c_includes_resolve_through_repository_headers(tmp_path):
    (tmp_path / "include").mkdir()
    (tmp_path / "src").mkdir()
    (tmp_path / "include" / "crypto_util.h").write_text("#pragma once\n#include <openssl/evp.h>\n")
    (tmp_path / "include" / "wrap.h").write_text('#pragma once\n#include "crypto_util.h"\n')
    (tmp_path / "src" / "a.c").write_text('#include "wrap.h"\nint f(void) { return EVP_md5() != 0; }\n')
    (tmp_path / "src" / "b.c").write_text('#include "other.h"\nint g(void) { return EVP_md5() != 0; }\n')
    inv = scan_path(str(tmp_path))
    got = {(f["file"].replace("\\", "/"), f["line"]): f for f in inv["findings"]}
    assert got[("src/a.c", 2)]["rule"] == "SHA1_MD5" and got[("src/a.c", 2)]["confidence"] == 1.0
    assert ("src/b.c", 2) not in got or got[("src/b.c", 2)].get("source") != "ast"
    assert {"C", "C++", "C#"} <= set(inv["tree_sitter_pass"]["languages"])


def test_c_algorithm_header_adds_its_rule_next_to_the_regex_tls_finding(tmp_path):
    (tmp_path / "k.c").write_text("#include <openssl/rsa.h>\n#include <openssl/x509.h>\n")
    got = by_line(scan_path(str(tmp_path)), "k.c")
    assert set(got[1]) == {"TLS_CLASSICAL", "RSA_KEYGEN"} and got[1]["RSA_KEYGEN"]["multi_rule"]
    assert set(got[2]) == {"TLS_CLASSICAL"}  # X509 is a call-site-only rule


# ------------------------------------------------------------------------------------------------ C#
CS = '''using System.Security.Cryptography;
using Certs = System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.Tokens;
class K {
    const string Legacy = "MD5";
    RSA _rsa = RSA.Create(3072);
    byte[] S(byte[] d) => _rsa.SignData(d, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
    object H() => HashAlgorithm.Create(Legacy);
    void E(Aes aes) { aes.Mode = CipherMode.ECB; aes.Mode = CipherMode.CBC; }
    object C(byte[] b) => new Certs.X509Certificate2(b);
    object J(SecurityKey k) => new SigningCredentials(k, SecurityAlgorithms.HmacSha256);
    object R(SecurityKey k) => new SigningCredentials(k, SecurityAlgorithms.EcdsaSha256);
    byte[] M(byte[] b) { using var md5 = MD5.Create(); return md5.ComputeHash(b); }
    byte[] Q(byte[] b) => System.Security.Cryptography.SHA1.HashData(b);
    byte[] G(byte[] b) => SHA256.HashData(b);
}
'''


def test_csharp_usings_aliases_and_locals():
    h = rules_by_line(CS, "C#")
    assert h[6] == {"RSA_KEYGEN"} and h[7] == {"SHA1_MD5", "RSA_KEYGEN"} and h[8] == {"SHA1_MD5"}
    assert h[9] == {"AES_WEAK_ECB"} and h[10] == {"X509"} and 11 not in h and h[12] == {"JWT_CLASSICAL"}
    assert h[13] == {"SHA1_MD5"} and h[14] == {"SHA1_MD5"} and 15 not in h


def test_csharp_needs_the_namespace():
    src = ("namespace Geo { class RSA { public static RSA Create() => new RSA(); }\n"
           "  static class R { static object P() => RSA.Create(); } }\n")
    assert rules_by_line(src, "C#") == {}
    # a global using in another file binds it
    src2 = "class A { object P() => MD5.Create(); }\n"
    assert rules_by_line(src2, "C#") == {}
    assert rules_by_line(src2, "C#", env=["System.Security.Cryptography"]) == {1: {"SHA1_MD5"}}


def test_csharp_global_usings_are_collected_across_files(tmp_path):
    (tmp_path / "GlobalUsings.cs").write_text("global using System.Security.Cryptography;\n")
    (tmp_path / "A.cs").write_text("class A { byte[] H(byte[] b) { using var h = MD5.Create(); return h.ComputeHash(b); } }\n")
    got = by_line(scan_path(str(tmp_path)), "A.cs")
    assert got[1]["SHA1_MD5"]["confidence"] >= 0.8


def test_c_family_lines_do_not_hide_embedded_pem(tmp_path, monkeypatch):
    """embedded_pem skips lines that already have a finding; lines only the new C/C++/C# pass claims must not count,
    or a PEM finding the old scanner reported there would be lost."""
    from aegis import noncode
    seen = {}
    real = noncode.embedded_pem

    def spy(rel, text, language, meta, taken):
        seen[rel] = set(taken)
        return real(rel, text, language, meta, taken)

    monkeypatch.setattr(noncode, "embedded_pem", spy)
    (tmp_path / "k.c").write_text("#include <openssl/evp.h>\nvoid *m(void) { return EVP_PKEY_CTX_new_id(EVP_PKEY_EC, 0); }\n")
    inv = scan_path(str(tmp_path))
    assert any(f["line"] == 2 and f.get("parser") == "tree-sitter" for f in inv["findings"])
    assert ("k.c", 2) not in seen["k.c"] and ("k.c", 1) in seen["k.c"]
