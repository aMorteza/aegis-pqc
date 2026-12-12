"""Put a hybrid post-quantum key exchange first in TLS server configuration.

`aegis scan` reports TLS key-exchange directives (nginx `ssl_ecdh_curve`, Envoy `ecdh_curves`, ...) but planned no
fix for them. This module rewrites the group list of those directives so the server offers X25519MLKEM768 (the
hybrid of X25519 and ML-KEM-768, FIPS 203) ahead of the classical groups it already had. Clients that do not
support the hybrid keep negotiating the classical groups that follow it.

Only key-exchange group lists are rewritten. Cipher suites and certificates are not the post-quantum gap here, and
protocol versions are only reported: a hybrid group needs TLS 1.3, so a configuration that caps the server at
TLS 1.2 gets an advisory rather than an edit.

The server's TLS library must know the group name, or the server refuses to start with the new configuration:
OpenSSL 3.5 or later (nginx, Apache httpd, HAProxy, ingress-nginx), or a BoringSSL/AWS-LC build with ML-KEM
(Envoy, HAProxy on AWS-LC). The output states this, and the default is a dry run that prints a diff.

Left alone on purpose:
- `auto`, an empty list, or a list that already names an ML-KEM group (the library default already offers the
  hybrid on OpenSSL 3.5, so the finding is an explicit list that leaves it out);
- lists of NIST curves only (FIPS or CNSA deployments): adding an X25519 hybrid there could break the policy that
  chose those curves, so these get an advisory naming the matching NIST hybrid instead of an edit.

Not covered yet: Terraform and cloud load-balancer TLS policies, Caddy, Traefik, Java keystores and `java.security`.
"""
from __future__ import annotations

import difflib
import os
import re

from .tls_budget import KEY_SHARES, RECOMMENDED_KEX

HYBRID = RECOMMENDED_KEX
NIST_HYBRID = {"P-256": "SecP256r1MLKEM768", "P-384": "SecP384r1MLKEM1024"}
assert HYBRID in KEY_SHARES and all(g in KEY_SHARES for g in NIST_HYBRID.values())

REQUIREMENT = ("needs a TLS library that knows the group: OpenSSL 3.5+ (nginx, Apache, HAProxy, ingress-nginx) or "
               "BoringSSL/AWS-LC with ML-KEM (Envoy); an older library refuses to start with this configuration")

_NIST = re.compile(r"^(?:prime256v1|secp256r1|p-?256|secp384r1|p-?384|secp521r1|p-?521)$", re.I)
_P384_UP = re.compile(r"384|521", re.I)
_PQ = re.compile(r"mlkem", re.I)

CONFIG_EXT = (".conf", ".cfg", ".yaml", ".yml")


def plan_groups(items: list[str]) -> tuple[str, str | None]:
    """Decide what to do with one group list. Returns (action, group): ("rewrite", group to prepend),
    ("advise", suggested group) or ("keep", None)."""
    names = [s.strip().strip("\"'") for s in items if s.strip().strip("\"'")]
    if not names or [n.lower() for n in names] == ["auto"] or any(_PQ.search(n) for n in names):
        return "keep", None
    if all(_NIST.match(n) for n in names):
        return "advise", NIST_HYBRID["P-384" if any(_P384_UP.search(n) for n in names) else "P-256"]
    return "rewrite", HYBRID


# One entry per inline directive: (server, line regex). Each regex captures (prefix, quote, value, quote, rest);
# the value is a group list separated by `:` (OpenSSL syntax) or `,` (Envoy flow list).
_INLINE = [
    ("nginx", re.compile(r"^(\s*ssl_ecdh_curve\s+)()([^;#\s]+)()(.*)$")),
    ("nginx", re.compile(r"^(\s*ssl_conf_command\s+(?:Groups|Curves)\s+)()([^;#\s]+)()(.*)$", re.I)),
    ("apache", re.compile(r"^(\s*SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+)(\"?)([^\"#\s]+)(\"?)(.*)$", re.I)),
    ("haproxy", re.compile(r"^(\s*ssl-default-(?:bind|server)-curves\s+)()(\S+)()(.*)$")),
    ("haproxy", re.compile(r"^(\s*(?:bind|server)\s.*?\bcurves\s+)()(\S+)()(.*)$")),
    ("ingress-nginx", re.compile(r"^(\s*ssl-ecdh-curve\s*:\s*)([\"']?)([^\"'#\s]+)([\"']?)(.*)$")),
    ("envoy", re.compile(r"^(\s*-?\s*ecdh_curves\s*:\s*\[)()([^\]]*)()(\].*)$")),
]
_ENVOY_BLOCK = re.compile(r"^(\s*-?\s*)ecdh_curves\s*:\s*(#.*)?$")
_LIST_ITEM = re.compile(r"^(\s*)-\s*([\"']?)([^\"'#\s]+)[\"']?\s*(#.*)?$")

# Protocol caps that rule out TLS 1.3 (report only).
_PROTO = [
    ("nginx", re.compile(r"^\s*ssl_protocols\s+([^;#]*)"), lambda v: "tlsv1.3" not in v.lower()),
    ("apache", re.compile(r"^\s*SSLProtocol\s+([^#]*)", re.I),
     lambda v: "-tlsv1.3" in v.lower() or ("tlsv1.3" not in v.lower() and "all" not in v.lower().split())),
    ("haproxy", re.compile(r"^\s*(?:ssl-default-(?:bind|server)-options|bind\s|server\s)(.*)$"),
     lambda v: bool(re.search(r"\bno-tlsv13\b|\bssl-max-ver\s+TLSv1\.[0-2]\b", v, re.I))),
    ("envoy", re.compile(r"^\s*tls_maximum_protocol_version\s*:\s*(\S+)"), lambda v: v.strip("\"'") in ("TLSv1_0", "TLSv1_1", "TLSv1_2")),
]


def remediate_text(text: str, path: str = "") -> tuple[str, list[dict]]:
    """Rewrite the group lists in one configuration file. Returns (new text, findings); each finding is a dict with
    line, server, action ("rewrite" | "advise"), and old/new or a note."""
    newline = "\r\n" if "\r\n" in text else "\n"
    lines = text.split(newline)
    is_yaml = path.lower().endswith((".yaml", ".yml"))
    out, findings = [], []
    i = 0
    while i < len(lines):
        raw = lines[i]
        stripped = raw.lstrip()
        if stripped.startswith("#"):
            out.append(raw); i += 1
            continue
        for server, rx, bad in _PROTO:
            m = (server == "envoy") == is_yaml and rx.match(raw.split("#", 1)[0])
            if m and bad(m.group(1)):
                findings.append({"line": i + 1, "server": server, "action": "advise",
                                 "note": "TLS 1.3 is disabled here; hybrid ML-KEM key exchange needs TLS 1.3"})
                break
        done = False
        for server, rx in _INLINE:
            if (server in ("envoy", "ingress-nginx")) != is_yaml:
                continue
            m = rx.match(raw)
            if not m:
                continue
            pre, q1, value, q2, rest = m.groups()
            sep = "," if server == "envoy" else ":"
            items = value.split(sep)
            action, group = plan_groups(items)
            if action == "rewrite":
                if server == "envoy":
                    first = items[0] if items else ""
                    lead = first[:len(first) - len(first.lstrip())]
                    quote = '"' if first.strip().startswith('"') else "'" if first.strip().startswith("'") else ""
                    new_value = f"{lead}{quote}{group}{quote}, " + value.lstrip() if value.strip() else group
                else:
                    new_value = group + sep + value
                new = pre + q1 + new_value + q2 + rest
                findings.append({"line": i + 1, "server": server, "action": "rewrite", "old": raw, "new": new})
                out.append(new)
            else:
                if action == "advise":
                    findings.append({"line": i + 1, "server": server, "action": "advise",
                                     "note": f"NIST-only group list; to keep the policy, prepend {group} instead of {HYBRID}"})
                out.append(raw)
            done = True
            break
        if done:
            i += 1
            continue
        mb = _ENVOY_BLOCK.match(raw) if is_yaml else None
        if mb:
            out.append(raw)
            j, items = i + 1, []
            while j < len(lines) and (mi := _LIST_ITEM.match(lines[j])) and len(mi.group(1)) >= len(mb.group(1)):
                items.append(mi)
                j += 1
            action, group = plan_groups([mi.group(3) for mi in items])
            if action == "rewrite" and items:
                ins = f"{items[0].group(1)}- {items[0].group(2)}{group}{items[0].group(2)}"
                findings.append({"line": i + 2, "server": "envoy", "action": "rewrite", "old": None, "new": ins})
                out.append(ins)
            elif action == "advise":
                findings.append({"line": i + 1, "server": "envoy", "action": "advise",
                                 "note": f"NIST-only group list; to keep the policy, add {group} instead of {HYBRID}"})
            out.extend(lines[i + 1:j])
            i = j
            continue
        out.append(raw)
        i += 1
    return newline.join(out), findings


def _files(paths: list[str]):
    for p in paths:
        if os.path.isfile(p):
            yield p
            continue
        for root, dirs, names in os.walk(p):
            dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in ("node_modules", "vendor"))
            for n in sorted(names):
                if n.lower().endswith(CONFIG_EXT):
                    yield os.path.join(root, n)


def remediate_paths(paths: list[str], write: bool = False) -> list[dict]:
    """Run remediate_text over files (directories are walked for .conf/.cfg/.yaml/.yml). Returns one record per file
    with findings: {path, findings, diff}. With write=True the rewritten files are saved."""
    results = []
    for f in _files(paths):
        try:
            with open(f, encoding="utf-8", newline="") as fh:
                text = fh.read()
        except (UnicodeDecodeError, OSError):
            continue
        new, findings = remediate_text(text, f)
        if not findings:
            continue
        diff = "".join(difflib.unified_diff(text.splitlines(True), new.splitlines(True), f"a/{f}", f"b/{f}"))
        if write and new != text:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(new)
        results.append({"path": f, "findings": findings, "diff": diff})
    return results


def cli_main(argv: list[str]) -> int:
    """aegis tls-config <path>... [--write] [--json]

    Put the hybrid group X25519MLKEM768 first in TLS key-exchange group lists (nginx, Apache, HAProxy, Envoy,
    ingress-nginx). Prints a diff and advisories; --write applies the edits. Exit status in a dry run: 1 when an
    edit is pending, else 0."""
    import json
    if not argv or "-h" in argv or "--help" in argv:
        print(cli_main.__doc__)
        return 0 if argv else 2
    write, as_json = "--write" in argv, "--json" in argv
    paths = [a for a in argv if not a.startswith("--")]
    results = remediate_paths(paths, write=write)
    pending = any(f["action"] == "rewrite" for r in results for f in r["findings"])
    if as_json:
        print(json.dumps({"requirement": REQUIREMENT, "written": write, "files": results}, indent=2))
    else:
        for r in results:
            if r["diff"]:
                print(r["diff"], end="")
            for f in r["findings"]:
                if f["action"] == "advise":
                    print(f"{r['path']}:{f['line']}: advisory ({f['server']}): {f['note']}")
        if pending:
            print(("Applied. " if write else "Dry run; pass --write to apply. ") + "The new group " + REQUIREMENT + ".")
        elif not results:
            print("tls-config: no TLS key-exchange group lists to change.")
    return 1 if pending and not write else 0
