"""Static check that a Python patch only uses names the pinned pqcrypto modules define (qualification finding G).

Under staged rollout at accept-both the existing tests never create an ML-DSA key, so a patch that calls a
nonexistent function (for example `ml_dsa_65.generate_keypair`) passes the patch phase and only fails in the model's
own new tests, where the test phase cannot repair the patch. This check runs in the patch phase instead, so the
error comes back as patch feedback. It only parses the changed files (ast); it never imports or runs them.
"""
import ast
import os

# The public names of pqcrypto 1.0.0 (pinned in requirements.txt and docker/sandbox-python.Dockerfile).
# tests/test_pqc_api.py checks these against the installed module when it is importable.
SIGN_NAMES = frozenset({"ALGORITHM", "PUBLIC_KEY_SIZE", "PublicKey", "SECRET_KEY_SIZE", "SIGNATURE_SIZE",
                        "SecretKey", "keygen", "sign", "verify"})
KEM_NAMES = frozenset({"ALGORITHM", "CIPHERTEXT_SIZE", "PUBLIC_KEY_SIZE", "PublicKey", "SECRET_KEY_SIZE",
                       "SHARED_SECRET_SIZE", "SecretKey", "decaps", "encaps", "keygen"})
USAGE = {"sign": "pk, sk = keygen(); sig = sign(sk, message); verify(pk, message, sig) returns None and raises on a "
                 "bad signature",
         "kem": "pk, sk = keygen(); ciphertext, shared_secret = encaps(pk); shared_secret = decaps(sk, ciphertext)"}


def _kind(module: str) -> str | None:
    """'sign' or 'kem' for a pqcrypto algorithm module (pqcrypto.sign.ml_dsa_65), else None."""
    parts = module.split(".")
    if len(parts) == 3 and parts[0] == "pqcrypto" and parts[1] in ("sign", "kem"):
        return parts[1]
    return None


def _allowed(kind: str) -> frozenset:
    return SIGN_NAMES if kind == "sign" else KEM_NAMES


def problems(source: str) -> list[tuple[int, str, str, str]]:
    """(line, module, name, kind) for each use of a name the pqcrypto module does not define."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []  # the existing tests report it
    bound: dict[str, str] = {}  # local name -> pqcrypto algorithm module
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            if node.module in ("pqcrypto.sign", "pqcrypto.kem"):
                for a in node.names:
                    bound[a.asname or a.name] = f"{node.module}.{a.name}"
            elif (k := _kind(node.module)):
                out += [(node.lineno, node.module, a.name, k) for a in node.names
                        if a.name != "*" and a.name not in _allowed(k)]
        elif isinstance(node, ast.Import):
            for a in node.names:
                if a.asname and _kind(a.name):
                    bound[a.asname] = a.name
    if bound:
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in bound:
                mod = bound[node.value.id]
                k = _kind(mod)
                if k and not node.attr.startswith("_") and node.attr not in _allowed(k):
                    out.append((node.lineno, mod, node.attr, k))
    return sorted(set(out))


def check(root: str, paths) -> str | None:
    """Patch feedback naming every unknown pqcrypto name in the changed Python files, or None."""
    lines = []
    kinds = set()
    for rel in sorted(paths):
        if not rel.endswith(".py"):
            continue
        p = os.path.join(root, rel)
        if not os.path.isfile(p):
            continue
        with open(p, encoding="utf-8", errors="replace") as fh:
            src = fh.read()
        for line, mod, name, k in problems(src):
            kinds.add(k)
            lines.append(f"- {rel}:{line}: {mod} has no `{name}`")
    if not lines:
        return None
    return ("Your patch uses names the installed pqcrypto (1.0.0) does not define:\n" + "\n".join(lines)
            + "\nIts modules define only: " + "; ".join(
                f"{'pqcrypto.sign.*' if k == 'sign' else 'pqcrypto.kem.*'}: {', '.join(sorted(_allowed(k)))} "
                f"({USAGE[k]})" for k in sorted(kinds)))
