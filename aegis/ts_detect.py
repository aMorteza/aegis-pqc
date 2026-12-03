"""Tree-sitter detection pass for Go, Rust, TypeScript/JavaScript and Java.

The line-regex pass finds algorithm names on a line; this pass finds crypto API use through the file's own
bindings, so it also sees what the regexes cannot:
- import aliases and namespaces (`import { generateKeyPairSync as genPair }`, `import * as nodeCrypto`,
  `md "crypto/md5"`, `use rsa::{RsaPrivateKey as Key}`, `type Aes128EcbEnc = ecb::Encryptor<Aes128>`);
- algorithm selectors held in constants (`MessageDigest.getInstance(LEGACY_ALG)`, `createCipheriv(MODE.toLowerCase())`);
- calls and types whose names carry no algorithm word (`RsaPrivateKey::new`, `SigningKey::generate` from ed25519-dalek,
  `KeyAgreement.getInstance("XDH")`).

Where a line already has a finding of the same rule (for example the regex only matched a trailing comment),
the existing finding is marked `ts_resolved` and its evidence is upgraded instead (aegis/findings.annotate); its ID
does not change, because IDs never depend on evidence.

A finding is emitted only when the callee or type resolves through an import (or a fully qualified path) to a
catalogued crypto API: the catalog below is written from the libraries' public APIs. Findings use source "ast"
(the same evidence as the Python AST pass: resolved call, code) plus `parser: tree-sitter`, and are skipped on any
line that already has a finding, so existing finding IDs never change. One finding per line.

If tree-sitter or a grammar is unavailable the pass reports it (inventory `tree_sitter_pass`), never silently."""
from __future__ import annotations

import os
import re

LANG_OF_EXT = {".py": "Python", ".go": "Go", ".rs": "Rust", ".ts": "TypeScript", ".tsx": "TypeScript", ".js": "JavaScript",
               ".mjs": "JavaScript", ".cjs": "JavaScript", ".java": "Java"}
MAX_BYTES = 1_000_000


def _parsers():
    import tree_sitter as ts
    out = {}
    try:
        import tree_sitter_go as g
        out["Go"] = ts.Parser(ts.Language(g.language()))
    except ImportError:
        pass
    try:
        import tree_sitter_rust as r
        out["Rust"] = ts.Parser(ts.Language(r.language()))
    except ImportError:
        pass
    try:
        import tree_sitter_typescript as t
        out["TypeScript"] = ts.Parser(ts.Language(t.language_typescript()))
        out["TSX"] = ts.Parser(ts.Language(t.language_tsx()))
    except ImportError:
        pass
    try:
        import tree_sitter_javascript as js
        out["JavaScript"] = ts.Parser(ts.Language(js.language()))
    except ImportError:
        pass
    try:
        import tree_sitter_java as j
        out["Java"] = ts.Parser(ts.Language(j.language()))
    except ImportError:
        pass
    return out


# ------------------------------------------------------------------------------------------------ helpers
def _t(n) -> str:
    return n.text.decode("utf-8", "ignore") if n is not None else ""


def _walk(n):
    stack = [n]
    while stack:
        x = stack.pop()
        yield x
        stack.extend(reversed(x.children))


def _strval(n):
    """Literal string value of a node (quotes stripped), else None."""
    if n is None:
        return None
    if n.type in ("interpreted_string_literal", "raw_string_literal", "string_literal", "string", "template_string"):
        if n.type == "template_string" and any(c.type == "template_substitution" for c in n.children):
            return None
        s = _t(n)
        if s.startswith(('r"', "r#")):
            s = s.lstrip("r#")
        return s.strip("\"'`#")
    return None


def _line(n) -> int:
    return n.start_point[0] + 1


# ------------------------------------------------------------------------------------------------ catalogs
# Algorithm-selector strings (Java JCA names, Node names, WebCrypto names), case-insensitive.
def _selector_rule(value: str, family: str = "") -> str | None:
    v = value.strip().lower()
    if not v:
        return None
    if family == "cipher":
        if v == "aes" or "/ecb" in v or v.endswith("-ecb") or v in ("aes-128-ecb", "aes-192-ecb", "aes-256-ecb"):
            return "AES_WEAK_ECB"
        if v.startswith("rsa"):
            return "RSA_KEYGEN"
        return None
    if family == "digest":
        return "SHA1_MD5" if v.replace("-", "") in ("md5", "sha1", "md4", "md2") or v in ("sha", "sha-1") else None
    if family == "cert":
        return "X509" if v in ("x.509", "x509") else None
    if family == "tls":
        return "TLS_CLASSICAL" if re.match(r"(tls|ssl|default)", v) else None
    # signatures / keys / agreement
    if re.search(r"with(rsa|rsaandmgf1)|^rsa|rsassa|rsa-pss|rsa-oaep|pkcs1", v):
        return "RSA_KEYGEN"
    if re.search(r"withecdsa|^ecdsa|^ec$|^ecdh$|secp\d+|prime256|p-?256|p-?384|p-?521|^ec-", v):
        return "ECDH_X25519" if v in ("ecdh",) and family == "agree" else "ECDSA"
    if re.search(r"ed25519|ed448|^eddsa", v):
        return "ED25519"
    if re.search(r"x25519|x448|^xdh", v):
        return "ECDH_X25519"
    if re.search(r"withdsa|^dsa|^dh$|diffiehellman|^dhe?$|^modp", v):
        return "DSA_DH"
    if v.replace("-", "") in ("md5", "sha1"):
        return "SHA1_MD5"
    return None


GO_PKG = {"crypto/rsa": "RSA_KEYGEN", "crypto/ecdsa": "ECDSA", "crypto/elliptic": "ECDSA",
          "crypto/ed25519": "ED25519", "golang.org/x/crypto/ed25519": "ED25519", "crypto/ecdh": "ECDH_X25519",
          "golang.org/x/crypto/curve25519": "ECDH_X25519", "crypto/dsa": "DSA_DH", "crypto/md5": "SHA1_MD5",
          "crypto/sha1": "SHA1_MD5", "crypto/x509": "X509", "crypto/tls": "TLS_CLASSICAL",
          "golang.org/x/crypto/nacl/box": "ECDH_X25519", "golang.org/x/crypto/nacl/sign": "ED25519"}
GO_PKG_PREFIX = {"github.com/golang-jwt/jwt": "JWT_CLASSICAL", "github.com/dgrijalva/jwt-go": "JWT_CLASSICAL",
                 "github.com/lestrrat-go/jwx": "JWT_CLASSICAL", "github.com/go-jose/go-jose": "JWT_CLASSICAL",
                 "gopkg.in/square/go-jose": "JWT_CLASSICAL"}
GO_ECDH_FUNCS = {"X25519": "ECDH_X25519", "P256": "ECDH_X25519", "P384": "ECDH_X25519", "P521": "ECDH_X25519"}

RS_CRATE = {"rsa": "RSA_KEYGEN", "p256": "ECDSA", "p384": "ECDSA", "p521": "ECDSA", "k256": "ECDSA", "ecdsa": "ECDSA",
            "secp256k1": "ECDSA", "ed25519_dalek": "ED25519", "ed25519": "ED25519", "x25519_dalek": "ECDH_X25519",
            "dsa": "DSA_DH", "md5": "SHA1_MD5", "md_5": "SHA1_MD5", "sha1": "SHA1_MD5", "sha1_smol": "SHA1_MD5",
            "ecb": "AES_WEAK_ECB", "jsonwebtoken": "JWT_CLASSICAL", "jwt_simple": "JWT_CLASSICAL",
            "josekit": "JWT_CLASSICAL", "rustls": "TLS_CLASSICAL", "tokio_rustls": "TLS_CLASSICAL",
            "native_tls": "TLS_CLASSICAL", "x509_parser": "X509", "x509_cert": "X509", "rcgen": "X509"}
# ring / aws-lc-rs / openssl: by the imported item's name.
RS_ITEM = [(re.compile(r"^RSA_|^Rsa|^rsa$"), "RSA_KEYGEN"), (re.compile(r"^ECDSA_|^EcdsaKeyPair"), "ECDSA"),
           (re.compile(r"^ED25519$|^Ed25519KeyPair"), "ED25519"), (re.compile(r"^X25519$"), "ECDH_X25519"),
           (re.compile(r"^(SslConnector|SslAcceptor|SslContext|SslMethod)$"), "TLS_CLASSICAL"),
           (re.compile(r"^X509"), "X509"), (re.compile(r"^(Md5|Sha1)$|^MessageDigest$"), None)]
RS_ITEM_CRATES = ("ring", "aws_lc_rs", "openssl")

NODE_CRYPTO = ("crypto", "node:crypto")
NODE_TLS = ("tls", "node:tls", "https", "node:https")
JS_JWT = {"jsonwebtoken", "jose", "jwks-rsa", "express-jwt", "jwt-decode", "node-jose"}
JS_LIB = {"node-rsa": "RSA_KEYGEN", "elliptic": "ECDSA", "@noble/secp256k1": "ECDSA", "@noble/curves/p256": "ECDSA",
          "@noble/curves/secp256k1": "ECDSA", "@noble/ed25519": "ED25519", "@noble/curves/ed25519": "ED25519",
          "tweetnacl": "ED25519", "md5": "SHA1_MD5", "sha1": "SHA1_MD5", "@peculiar/x509": "X509", "pkijs": "X509"}

JAVA_GETINSTANCE = {"Signature": "sig", "KeyPairGenerator": "key", "KeyFactory": "key", "KeyAgreement": "agree",
                    "Cipher": "cipher", "MessageDigest": "digest", "CertificateFactory": "cert", "SSLContext": "tls"}
JAVA_TYPE = {
    "RSA_KEYGEN": {"RSAPublicKey", "RSAPrivateKey", "RSAPrivateCrtKey", "RSAKeyGenParameterSpec", "RSAPublicKeySpec",
                   "RSAPrivateKeySpec", "RSAPrivateCrtKeySpec", "RSASSASigner", "RSASSAVerifier", "RSAKey", "RSAEncrypter",
                   "RSADecrypter", "OAEPParameterSpec", "PSSParameterSpec"},
    "ECDSA": {"ECPublicKey", "ECPrivateKey", "ECGenParameterSpec", "ECParameterSpec", "ECPoint", "ECPublicKeySpec",
              "ECPrivateKeySpec", "ECDSASigner", "ECDSAVerifier", "ECKey"},
    "ED25519": {"EdECPublicKey", "EdECPrivateKey", "EdECPoint", "EdDSAParameterSpec", "Ed25519Signer", "Ed25519Verifier",
                "OctetKeyPair"},
    "ECDH_X25519": {"XECPublicKey", "XECPrivateKey", "XECPublicKeySpec", "XECPrivateKeySpec", "X25519Decrypter",
                    "X25519Encrypter"},
    "DSA_DH": {"DSAPublicKey", "DSAPrivateKey", "DSAParameterSpec", "DHParameterSpec", "DHPublicKey", "DHPrivateKey",
               "DHPublicKeySpec", "DHGenParameterSpec"},
    "X509": {"X509Certificate", "CertificateFactory", "X509TrustManager", "X509EncodedKeySpec", "X509CRL"},
    "TLS_CLASSICAL": {"SSLContext", "SSLSocketFactory", "SSLSocket", "SSLServerSocketFactory", "SSLServerSocket",
                      "HttpsURLConnection", "TrustManagerFactory", "KeyManagerFactory", "SSLEngine", "SSLParameters"},
    "JWT_CLASSICAL": {"Jwts", "JWSObject", "SignedJWT", "JWSHeader", "JWSAlgorithm", "JWTClaimsSet", "JWT",
                      "JwtParser", "JwtBuilder", "DecodedJWT", "JWTVerifier"},
}
JAVA_TYPE_RULE = {name: rule for rule, names in JAVA_TYPE.items() for name in names}
JAVA_PKG_OK = re.compile(r"^(java\.security|javax\.crypto|javax\.net\.ssl|java\.security\.cert|java\.security\.spec|"
                         r"java\.security\.interfaces|javax\.crypto\.spec|io\.jsonwebtoken|com\.nimbusds|com\.auth0|"
                         r"org\.bouncycastle)\b")


# ------------------------------------------------------------------------------------------------ per language
class _Ctx:
    def __init__(self, text: str):
        self.text = text
        self.consts: dict[str, str] = {}
        self.hits: dict[int, tuple[str, str]] = {}  # line -> (rule, what)

    def add(self, node, rule, what):
        if rule and _line(node) not in self.hits:
            self.hits[_line(node)] = (rule, what)

    def value(self, n):
        """Resolve an argument to a string: literal, constant, or X.toLowerCase()/toUpperCase()/strings.ToLower(X)."""
        if n is None:
            return None
        s = _strval(n)
        if s is not None:
            return s
        if n.type == "identifier" or n.type == "field_access":
            return self.consts.get(_t(n).split(".")[-1])
        if n.type in ("call_expression", "method_invocation"):
            fn = n.child_by_field_name("function") or n.child_by_field_name("name")
            obj = None
            if fn is not None and fn.type == "member_expression":
                obj = fn.child_by_field_name("object"); name = _t(fn.child_by_field_name("property"))
            elif n.type == "method_invocation":
                obj = n.child_by_field_name("object"); name = _t(n.child_by_field_name("name"))
            else:
                name = _t(fn).split(".")[-1]
                args = n.child_by_field_name("arguments")
                obj = args.named_children[0] if args is not None and args.named_children else None
            if name in ("toLowerCase", "toUpperCase", "ToLower", "ToUpper", "trim", "toString"):
                return self.value(obj)
        return None


def _scan_go(root, ctx):
    alias: dict[str, str] = {}
    for n in _walk(root):
        if n.type == "import_spec":
            path = _strval(n.child_by_field_name("path")) or ""
            name = n.child_by_field_name("name")
            local = _t(name) if name is not None and name.type == "package_identifier" else path.rstrip("/").split("/")[-1]
            if re.fullmatch(r"v\d+", local):
                local = path.rstrip("/").split("/")[-2]
            local = local.replace("-", "")
            rule = GO_PKG.get(path) or next((r for p, r in GO_PKG_PREFIX.items() if path.startswith(p)), None)
            if rule:
                alias[local] = path
                ctx.add(n, rule, f"import {path}")
        elif n.type in ("const_spec", "var_spec"):
            names = [c for c in n.children if c.type == "identifier"]
            vals = n.child_by_field_name("value")
            if names and vals is not None and vals.named_children:
                v = _strval(vals.named_children[0])
                if v is not None:
                    ctx.consts[_t(names[0])] = v
    has_mode = re.search(r"cipher\.New(GCM|CBC|CTR|CFB|OFB)", ctx.text) is not None
    aes_alias = next((a for a, p in alias.items() if p == "crypto/aes"), None) or ("aes" if '"crypto/aes"' in ctx.text else None)
    for n in _walk(root):
        if n.type == "selector_expression":
            op = n.child_by_field_name("operand"); fld = _t(n.child_by_field_name("field"))
            if op is not None and op.type == "identifier" and _t(op) in alias:
                path = alias[_t(op)]
                rule = GO_ECDH_FUNCS.get(fld) if path == "crypto/ecdh" else (
                    GO_PKG.get(path) or next((r for p, r in GO_PKG_PREFIX.items() if path.startswith(p)), None))
                ctx.add(n, rule, f"{path}.{fld}")
        elif n.type == "call_expression" and aes_alias and not has_mode:
            fn = n.child_by_field_name("function")
            if fn is not None and fn.type == "selector_expression" and _t(fn.child_by_field_name("field")) in ("Encrypt", "Decrypt"):
                ctx.add(n, "AES_WEAK_ECB", "raw AES block Encrypt/Decrypt without a cipher mode (ECB)")


def _rs_use_paths(n, prefix=""):
    """Yield (local_name, full_path) from a use-declaration argument."""
    t = n.type
    if t in ("identifier", "self", "crate", "super"):
        p = (prefix + "::" + _t(n)) if prefix else _t(n)
        yield _t(n), p
    elif t == "scoped_identifier":
        yield _t(n.child_by_field_name("name")), (prefix + "::" if prefix else "") + _t(n)
    elif t == "use_as_clause":
        path = n.child_by_field_name("path"); al = n.child_by_field_name("alias")
        yield _t(al), (prefix + "::" if prefix else "") + _t(path)
    elif t == "scoped_use_list":
        path = n.child_by_field_name("path"); lst = n.child_by_field_name("list")
        base = (prefix + "::" if prefix else "") + _t(path) if path is not None else prefix
        if lst is not None:
            for c in lst.named_children:
                yield from _rs_use_paths(c, base)
    elif t == "use_list":
        for c in n.named_children:
            yield from _rs_use_paths(c, prefix)
    elif t == "use_wildcard":
        pass


def _rs_rule(path: str) -> str | None:
    parts = [p for p in path.split("::") if p not in ("crate", "self", "super", "")]
    if not parts:
        return None
    crate = parts[0]
    if crate in RS_ITEM_CRATES:
        for seg in parts[1:]:
            for rx, rule in RS_ITEM:
                if rx.search(seg):
                    return rule
        if crate == "openssl" and len(parts) > 1:
            return {"rsa": "RSA_KEYGEN", "ec": "ECDSA", "dsa": "DSA_DH", "x509": "X509", "ssl": "TLS_CLASSICAL"}.get(parts[1])
        return None
    return RS_CRATE.get(crate)


def _scan_rust(root, ctx):
    bound: dict[str, str] = {}
    for n in _walk(root):
        if n.type == "use_declaration":
            arg = n.child_by_field_name("argument")
            if arg is None:
                continue
            for local, path in _rs_use_paths(arg):
                rule = _rs_rule(path)
                if rule:
                    bound[local] = path
                    ctx.add(n, rule, f"use {path}")
        elif n.type == "type_item":
            name = n.child_by_field_name("name"); ty = n.child_by_field_name("type")
            if name is not None and ty is not None:
                head = _t(ty).split("<")[0].strip()
                root_seg = head.split("::")[0]
                path = bound.get(root_seg, "") + head[len(root_seg):] if root_seg in bound else head
                rule = _rs_rule(path)
                if rule:
                    bound[_t(name)] = path
                    ctx.add(n, rule, f"type alias of {path}")
        elif n.type == "const_item" or n.type == "static_item":
            name = n.child_by_field_name("name"); val = n.child_by_field_name("value")
            v = _strval(val)
            if name is not None and v is not None:
                ctx.consts[_t(name)] = v
    def emit(n, path):
        rule = _rs_rule(path)
        if rule in CALL_ONLY_RULES and not _rs_in_call(n):
            return  # protocol/format libraries: only call sites, not every type or enum mention
        ctx.add(n, rule, path)

    for n in _walk(root):
        if n.type == "scoped_identifier" or n.type == "scoped_type_identifier":
            if n.parent is not None and n.parent.type in ("scoped_identifier", "use_declaration", "scoped_use_list",
                                                          "use_as_clause", "use_list", "scoped_type_identifier"):
                continue
            txt = _t(n)
            head = txt.split("::")[0]
            path = (bound[head] + txt[len(head):]) if head in bound else txt
            emit(n, path)
        elif n.type in ("identifier", "type_identifier") and _t(n) in bound:
            p = n.parent
            if p is not None and p.type in ("use_declaration", "use_as_clause", "use_list", "scoped_use_list", "type_item",
                                            "scoped_identifier", "scoped_type_identifier"):
                continue
            emit(n, bound[_t(n)])


CALL_ONLY_RULES = {"X509", "TLS_CLASSICAL", "JWT_CLASSICAL"}


def _rs_in_call(n) -> bool:
    """True when n is (part of) the callee of a call expression: `X::new(..)`, `x509_parser::parse(..)`."""
    cur = n
    for _ in range(3):
        p = cur.parent
        if p is None:
            return False
        if p.type == "call_expression" and p.child_by_field_name("function") is not None and \
                p.child_by_field_name("function").start_byte <= cur.start_byte < p.child_by_field_name("function").end_byte:
            return True
        if p.type not in ("scoped_identifier", "generic_function", "field_expression"):
            return False
        cur = p
    return False


def _js_module_rule(mod: str, member: str | None, args, ctx) -> str | None:
    if mod in NODE_CRYPTO:
        a0 = ctx.value(args[0]) if args else None
        m = member or ""
        if m in ("createHash", "createHmac", "hash"):
            return _selector_rule(a0 or "", "digest")
        if m in ("generateKeyPair", "generateKeyPairSync", "generateKey", "generateKeySync"):
            return _selector_rule(a0 or "", "key")
        if m in ("createCipheriv", "createDecipheriv", "createCipher", "createDecipher"):
            return _selector_rule(a0 or "", "cipher")
        if m in ("createSign", "createVerify", "sign", "verify"):
            v = (a0 or "").lower()
            return ("RSA_KEYGEN" if v.startswith("rsa") else "ECDSA" if "ecdsa" in v else
                    "SHA1_MD5" if v.replace("-", "") in ("sha1", "md5") else None)
        if m in ("createECDH", "diffieHellman"):
            return "ECDH_X25519"
        if m in ("createDiffieHellman", "getDiffieHellman", "createDiffieHellmanGroup"):
            return "DSA_DH"
        if m in ("publicEncrypt", "privateDecrypt", "privateEncrypt", "publicDecrypt"):
            return "RSA_KEYGEN"
        if m == "X509Certificate":
            return "X509"
        return None
    if mod in NODE_TLS:
        return "TLS_CLASSICAL" if member in ("connect", "createServer", "createSecureContext", "TLSSocket", "Agent",
                                             "request", "get", "SecureContext") else None
    if mod in JS_JWT:
        # symmetric JWE helpers and encoders are not classical public-key JWT surfaces
        if member and re.search(r"(?i)encrypt|decrypt|base64|errors|decodeProtectedHeader|cryptoRuntime", member):
            return None
        return "JWT_CLASSICAL" if member is None or member[:1].isalpha() else None
    if mod in JS_LIB:
        return JS_LIB[mod]
    if mod == "node-forge" and member:
        return None
    return None


def _js_webcrypto(n, ctx):
    """crypto.subtle.<op>({ name: "RSA-PSS" | "ECDSA" | ... }) and string algorithm arguments."""
    args = n.child_by_field_name("arguments")
    if args is None:
        return None
    for a in args.named_children:
        v = ctx.value(a)
        if v is None and a.type == "object":
            for pair in a.named_children:
                if pair.type == "pair" and _t(pair.child_by_field_name("key")).strip("\"'") == "name":
                    v = ctx.value(pair.child_by_field_name("value"))
        if v:
            r = _selector_rule(v, "key")
            if r:
                return r
    return None


def _scan_js(root, ctx):
    bind: dict[str, tuple[str, str | None]] = {}  # local -> (module, member or None for namespace/default)
    for n in _walk(root):
        if n.type == "import_statement":
            src = _strval(n.child_by_field_name("source")) or ""
            for c in _walk(n):
                if c.type == "import_specifier":
                    name = _t(c.child_by_field_name("name")); al = c.child_by_field_name("alias")
                    bind[_t(al) if al is not None else name] = (src, name)
                elif c.type == "namespace_import":
                    ids = [x for x in c.named_children if x.type == "identifier"]
                    if ids:
                        bind[_t(ids[0])] = (src, None)
                elif c.type == "import_clause":
                    for x in c.named_children:
                        if x.type == "identifier":
                            bind[_t(x)] = (src, None)
            if _js_module_rule(src, None, [], ctx) or src in NODE_CRYPTO + NODE_TLS:
                rule = _js_module_rule(src, None, [], ctx)
                if rule:
                    ctx.add(n, rule, f"import {src}")
        elif n.type == "variable_declarator":
            name = n.child_by_field_name("name"); val = n.child_by_field_name("value")
            if val is None:
                continue
            v = _strval(val)
            if v is not None and name is not None and name.type == "identifier":
                ctx.consts[_t(name)] = v
            if val.type == "call_expression" and _t(val.child_by_field_name("function")) == "require":
                a = val.child_by_field_name("arguments")
                src = _strval(a.named_children[0]) if a is not None and a.named_children else None
                if src is None:
                    continue
                if name is not None and name.type == "identifier":
                    bind[_t(name)] = (src, None)
                elif name is not None and name.type == "object_pattern":
                    for p in name.named_children:
                        if p.type == "shorthand_property_identifier_pattern":
                            bind[_t(p)] = (src, _t(p))
                        elif p.type == "pair_pattern":
                            bind[_t(p.child_by_field_name("value"))] = (src, _t(p.child_by_field_name("key")))
    for n in _walk(root):
        if n.type not in ("call_expression", "new_expression"):
            continue
        fn = n.child_by_field_name("function") or n.child_by_field_name("constructor")
        args_node = n.child_by_field_name("arguments")
        args = args_node.named_children if args_node is not None else []
        if fn is None:
            continue
        if fn.type == "identifier" and _t(fn) in bind:
            mod, member = bind[_t(fn)]
            ctx.add(n, _js_module_rule(mod, member, args, ctx), f"{mod}.{member}")
        elif fn.type == "member_expression":
            obj = fn.child_by_field_name("object"); prop = _t(fn.child_by_field_name("property"))
            otext = _t(obj)
            if obj.type == "identifier" and otext in bind:
                mod, member = bind[otext]
                if member is None:
                    ctx.add(n, _js_module_rule(mod, prop, args, ctx), f"{mod}.{prop}")
                elif mod in JS_JWT or mod in JS_LIB:
                    ctx.add(n, _js_module_rule(mod, member, args, ctx), f"{mod}.{member}.{prop}")
            elif otext.endswith("subtle") and prop in ("generateKey", "importKey", "sign", "verify", "deriveKey",
                                                      "deriveBits", "encrypt", "decrypt", "unwrapKey", "wrapKey"):
                ctx.add(n, _js_webcrypto(n, ctx), f"WebCrypto subtle.{prop}")


def _scan_java(root, ctx):
    imported: dict[str, str] = {}   # simple name -> fqcn
    wild: list[str] = []
    for n in _walk(root):
        if n.type == "import_declaration":
            txt = _t(n).replace("import", "", 1).replace("static", "", 1).strip().rstrip(";").strip()
            if txt.endswith(".*"):
                if JAVA_PKG_OK.match(txt):
                    wild.append(txt[:-2])
            elif JAVA_PKG_OK.match(txt):
                imported[txt.split(".")[-1]] = txt
                rule = JAVA_TYPE_RULE.get(txt.split(".")[-1])
                if rule:
                    ctx.add(n, rule, f"import {txt}")
        elif n.type == "variable_declarator":
            name = n.child_by_field_name("name"); val = n.child_by_field_name("value")
            v = _strval(val)
            if name is not None and v is not None:
                ctx.consts[_t(name)] = v

    def known(simple: str) -> bool:
        return simple in imported or bool(wild) and simple in JAVA_GETINSTANCE.keys() | JAVA_TYPE_RULE.keys()

    for n in _walk(root):
        if n.type == "method_invocation":
            obj = n.child_by_field_name("object"); name = _t(n.child_by_field_name("name"))
            otext = _t(obj).split(".")[-1] if obj is not None else ""
            args_node = n.child_by_field_name("arguments")
            args = args_node.named_children if args_node is not None else []
            if name == "getInstance" and otext in JAVA_GETINSTANCE and (known(otext) or _t(obj).startswith(("java", "javax"))):
                v = ctx.value(args[0]) if args else None
                fam = JAVA_GETINSTANCE[otext]
                rule = _selector_rule(v or "", fam) if v else None
                ctx.add(n, rule, f"{otext}.getInstance({v!r})")
            elif otext in ("Jwts", "JWT") and known(otext):
                ctx.add(n, "JWT_CLASSICAL", f"{otext}.{name}")
            elif otext == "JWSAlgorithm" or (otext == "Algorithm" and "com.auth0" in " ".join(imported.values())):
                ctx.add(n, "JWT_CLASSICAL", f"{otext}.{name}")
        elif n.type in ("type_identifier",):
            simple = _t(n)
            if simple in JAVA_TYPE_RULE and known(simple):
                ctx.add(n, JAVA_TYPE_RULE[simple], simple)
        elif n.type == "field_access":
            if _t(n.child_by_field_name("object")).split(".")[-1] == "JWSAlgorithm":
                ctx.add(n, "JWT_CLASSICAL", _t(n))


# ------------------------------------------------------------------------------------------------ Python (stdlib ast)
PY_PREFIX = [  # longest prefix wins; value: rule, or None to defer to _py_call_rule
    ("cryptography.hazmat.primitives.asymmetric.rsa", "RSA_KEYGEN"),
    ("cryptography.hazmat.primitives.asymmetric.padding", "RSA_KEYGEN"),
    ("cryptography.hazmat.primitives.asymmetric.ec", "ECDSA"),
    ("cryptography.hazmat.primitives.asymmetric.ed25519", "ED25519"),
    ("cryptography.hazmat.primitives.asymmetric.ed448", "ED25519"),
    ("cryptography.hazmat.primitives.asymmetric.x25519", "ECDH_X25519"),
    ("cryptography.hazmat.primitives.asymmetric.x448", "ECDH_X25519"),
    ("cryptography.hazmat.primitives.asymmetric.dsa", "DSA_DH"),
    ("cryptography.hazmat.primitives.asymmetric.dh", "DSA_DH"),
    ("cryptography.hazmat.primitives.ciphers.modes.ECB", "AES_WEAK_ECB"),
    ("cryptography.x509", "X509"),
    ("hashlib.md5", "SHA1_MD5"), ("hashlib.sha1", "SHA1_MD5"),
    ("ssl.create_default_context", "TLS_CLASSICAL"), ("ssl.SSLContext", "TLS_CLASSICAL"),
    ("ssl.wrap_socket", "TLS_CLASSICAL"), ("ssl._create_unverified_context", "TLS_CLASSICAL"),
    ("jwt", "JWT_CLASSICAL"), ("jose.jwt", "JWT_CLASSICAL"), ("jose.jws", "JWT_CLASSICAL"), ("jwcrypto", "JWT_CLASSICAL"),
    ("authlib.jose", "JWT_CLASSICAL"),
    ("nacl.signing", "ED25519"), ("nacl.public", "ECDH_X25519"),
    ("ecdsa", "ECDSA"), ("rsa", "RSA_KEYGEN"),
    ("Crypto.PublicKey.RSA", "RSA_KEYGEN"), ("Cryptodome.PublicKey.RSA", "RSA_KEYGEN"),
    ("Crypto.PublicKey.ECC", "ECDSA"), ("Cryptodome.PublicKey.ECC", "ECDSA"),
    ("Crypto.PublicKey.DSA", "DSA_DH"), ("Cryptodome.PublicKey.DSA", "DSA_DH"),
    ("Crypto.Signature.pkcs1_15", "RSA_KEYGEN"), ("Crypto.Signature.pss", "RSA_KEYGEN"),
    ("Crypto.Cipher.PKCS1_OAEP", "RSA_KEYGEN"), ("Crypto.Hash.MD5", "SHA1_MD5"), ("Crypto.Hash.SHA1", "SHA1_MD5"),
    ("OpenSSL.crypto.load_certificate", "X509"), ("OpenSSL.crypto.X509", "X509"),
    ("paramiko.RSAKey", "RSA_KEYGEN"), ("paramiko.ECDSAKey", "ECDSA"), ("paramiko.Ed25519Key", "ED25519"),
    ("paramiko.DSSKey", "DSA_DH"),
]


def _py_rule(full: str, call, ctx) -> str | None:
    import ast
    if full in ("hashlib.new", "hmac.new", "hmac.digest"):
        args = list(call.args) + [k.value for k in call.keywords if k.arg in ("name", "digestmod")]
        cand = args[0] if full == "hashlib.new" and call.args else (args[2] if len(args) > 2 else
                                                                   next((k.value for k in call.keywords if k.arg == "digestmod"), None))
        if isinstance(cand, ast.Constant) and isinstance(cand.value, str):
            return _selector_rule(cand.value, "digest")
        if isinstance(cand, ast.Name):
            v = ctx.consts.get(cand.id)
            if v:
                return _selector_rule(v, "digest")
        if isinstance(cand, ast.Attribute) and cand.attr in ("md5", "sha1"):
            return "SHA1_MD5"
        return None
    if full.startswith(("Crypto.Cipher.AES", "Cryptodome.Cipher.AES")) and full.endswith(".new"):
        if any(isinstance(a, ast.Attribute) and a.attr == "MODE_ECB" for a in list(call.args) + [k.value for k in call.keywords]):
            return "AES_WEAK_ECB"
        return None
    best = None
    for pre, rule in PY_PREFIX:
        if (full == pre or full.startswith(pre + ".")) and (best is None or len(pre) > len(best[0])):
            best = (pre, rule)
    return best[1] if best else None


def _scan_python(text: str, ctx) -> None:
    import ast
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return
    names: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                names[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                if a.name != "*":
                    names[a.asname or a.name] = f"{node.module}.{a.name}"
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            ctx.consts[node.targets[0].id] = node.value.value

    def full(expr):
        parts = []
        while isinstance(expr, ast.Attribute):
            parts.append(expr.attr); expr = expr.value
        if isinstance(expr, ast.Name) and expr.id in names:
            return ".".join([names[expr.id]] + parts[::-1])
        return None

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = full(node.func)
            if fn:
                rule = _py_rule(fn, node, ctx)
                if rule and node.lineno not in ctx.hits:
                    ctx.hits[node.lineno] = (rule, fn)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            mods = ([a.name for a in node.names] if isinstance(node, ast.Import) else
                    [f"{node.module}.{a.name}" for a in node.names] if node.module and not node.level else [])
            for m in mods:
                class _C:  # a dummy call: imports have no arguments
                    args, keywords = [], []
                rule = _py_rule(m, _C, ctx) if not m.startswith(("hashlib.new", "hmac.")) else None
                if rule and node.lineno not in ctx.hits:
                    ctx.hits[node.lineno] = (rule, f"import {m}")


SCANNERS = {"Go": _scan_go, "Rust": _scan_rust, "TypeScript": _scan_js, "JavaScript": _scan_js, "Java": _scan_java}


def detect_text(text: str, language: str, parsers: dict, tsx: bool = False) -> dict[int, tuple[str, str]]:
    if language == "Python":
        ctx = _Ctx(text); _scan_python(text, ctx); return ctx.hits
    p = parsers.get("TSX" if tsx else language)
    if p is None or language not in SCANNERS:
        return {}
    tree = p.parse(text.encode("utf-8", "ignore"))
    ctx = _Ctx(text)
    SCANNERS[language](tree.root_node, ctx)
    return ctx.hits


def ts_pass(root: str, cache: dict, existing: list, meta: dict, langs_of: dict) -> tuple[list, dict]:
    """Findings for files already read by the line pass (`cache`: rel -> (text, cls)). Returns (findings, status)."""
    from .rules import TNFL_BASE, TNFL_LONG_LIVED
    error = None
    try:
        parsers = _parsers()
    except ImportError as e:  # the Python binding pass (stdlib ast) still runs
        parsers, error = {}, f"{type(e).__name__}: {e}"[:200]
    taken = {(f["file"], f["line"]): f for f in existing}
    out, missing = [], set()
    for rel, (text, _cls) in cache.items():
        ext = os.path.splitext(rel)[1].lower()
        lang = LANG_OF_EXT.get(ext)
        if lang is None or len(text) > MAX_BYTES:
            continue
        if lang not in parsers and lang != "Python":
            missing.add(lang); continue
        try:
            hits = detect_text(text, lang, parsers, tsx=ext == ".tsx")
        except Exception:
            continue
        lines = text.splitlines()
        for ln, (rule, what) in sorted(hits.items()):
            if (rel, ln) in taken:
                prev = taken[(rel, ln)]
                if prev["rule"] == rule and not what.startswith(("import ", "use ")):
                    # same rule proven by a resolved call/type in code: upgrade evidence, the ID is unchanged
                    prev["ts_resolved"] = what
                continue
            if rule not in meta:
                continue
            rid, _rx, alg, cat, sev, hndl, rep, fips = meta[rule]
            line = lines[ln - 1] if 0 < ln <= len(lines) else ""
            tnfl = TNFL_BASE.get(rule, False)
            long_lived = tnfl and any(k in (line + " " + rel).lower() for k in TNFL_LONG_LIVED)
            reason = ("Signed evidence trusted today becomes forgeable after CRQC; long-lived context means the forgery "
                      "rewrites history that must still verify past 2035." if long_lived else
                      "Classical signature: forgeable after CRQC for any verifier still accepting it." if tnfl else
                      "Not an authenticity surface (confidentiality/integrity axis instead).")
            out.append({"rule": rule, "file": rel, "line": ln, "source": "ast", "parser": "tree-sitter",
                        "resolved": what, "trust_now_forge_later": tnfl,
                        "tnfl_horizon": "long-lived" if long_lived else ("standard" if tnfl else "n/a"), "tnfl_reason": reason,
                        "language": langs_of.get(ext, lang), "algorithm": alg, "category": cat, "severity": sev,
                        "harvest_now_decrypt_later": hndl, "replacement": rep, "standard": fips,
                        "snippet": line.strip()[:160]})
    status = {"status": "unavailable" if error else "ok" if not missing else "partial",
              "languages": sorted((set(parsers) - {"TSX"}) | {"Python"}), "findings": len(out)}
    if error:
        status["error"] = error
    if missing:
        status["missing_grammars"] = sorted(missing)
    return out, status
