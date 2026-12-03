#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Aegis-PQC standalone verifier. Single file, no Aegis install required.
Requires only: pip install pqcrypto

Usage:
  python3 aegis-verify.py bundle <aegis-run.json | bundle.json> --trust <fp> [--trust <fp>...] [--any-verdict]
                                [--allow-scope-override] [--require-scope <scope sha3>]
  python3 aegis-verify.py anchor <anchor.json> <evidence-file> --trust <ml-fp> --trust <slh-fp>
  python3 aegis-verify.py reanchor-artifact <record.json> <artifact> --trust <ml-fp> --trust <slh-fp>
          --classical-trust <ed25519-fp> [--anchored-not-after <ISO-8601>]

Trusted signer fingerprints (SHA3-256 of the raw public key, hex) come from
--trust or AEGIS_TRUSTED_KEYS (comma separated). Without a pinned key nothing
verifies: a key embedded in the record proves nothing about who signed it.

Bundle checks: ML-DSA-65 signature over the full canonical bundle body (any
edited field fails), signer pinned, and when the run record carries them,
inventory hash, plan hash and RFC 6962 Merkle root recomputed (format 1.1:
including the inference records). Inference records never affect the verdict. Format 1.2 adds
eligibility: finding ids must exist in the inventory with the same rule, policy and scope hashes are
recomputed from the run record's policy_definition and scope_document, and a bundle whose scope was
overridden fails unless --allow-scope-override. By default the verdict must also be SHIP;
--any-verdict checks authenticity only. Unknown bundle versions fail. --require-scope <sha3> (pilot
verification) additionally requires a 1.2 bundle signed under exactly that pilot scope.

Artifact re-anchor (anchor format 3) additionally needs `cryptography` for the
Ed25519 check, and a SEPARATE classical pin set (--classical-trust or
AEGIS_CLASSICAL_TRUSTED_KEYS); --trust never satisfies a classical pin.
Relying-party policy (bundles; checked over signed fields, all optional): --min-mutation-score F
(killed / (total - equivalent), 0..1), --max-equivalent N, --min-mutants N (judged mutants),
--base-commit SHA (subject.base.git_commit prefix, at least 7 hex chars). A bundle without a mutation
gate fails any mutation policy.
Exit code 0 = verified, 1 = failed, 2 = usage."""
import base64
import hashlib
import json
import os
import sys

SIG_DOMAIN = b"AEGIS-BUNDLE-v1\n"
KNOWN_VERSIONS = ("1.0", "1.1", "1.2")


def _h(b): return hashlib.sha3_256(b).digest()
def canonical_json(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def fp(pk): return hashlib.sha3_256(pk).hexdigest()


def merkle_root(leaves):
    def mth(items):
        if not items: return _h(b"")
        if len(items) == 1: return _h(b"\x00" + items[0])
        k = 1
        while k * 2 < len(items): k *= 2
        return _h(b"\x01" + mth(items[:k]) + mth(items[k:]))
    return mth(leaves).hex()


def _sha3_json(o): return hashlib.sha3_256(canonical_json(o)).hexdigest()


def _obj(x):
    """A record field that must be a JSON object: anything else reads as empty (and fails the checks that need it)."""
    return x if isinstance(x, dict) else {}


def _objs(x):
    """A record field that must be a list of JSON objects: non-lists read as empty, non-object items are dropped."""
    return [i for i in x if isinstance(i, dict)] if isinstance(x, list) else []


def _check_eligibility(run, b, checks):
    el = b.get("eligibility")
    if not isinstance(el, dict):
        checks["eligibility_present"] = False
        return False
    pol, scope = _obj(el.get("policy")), _obj(el.get("scope"))
    checks["eligibility_policy_matches_subject"] = pol.get("id") == _obj(b.get("subject")).get("policy")
    raw = el.get("findings")
    items = _objs(raw)
    ids = [x.get("id") for x in items]
    checks["eligibility_has_findings"] = (bool(ids) and isinstance(raw, list) and len(items) == len(raw)
                                          and len(set(map(repr, ids))) == len(ids))
    inv = run.get("inventory")
    if inv is not None:
        rules = {f.get("id"): f.get("rule") for f in _objs(_obj(inv).get("findings"))}
        checks["eligibility_findings_in_inventory"] = all(
            x.get("id") in rules and rules[x.get("id")] == x.get("rule") for x in items)
    if run.get("policy_definition") is not None:
        d = _obj(run["policy_definition"])
        checks["policy_hash_matches"] = (_sha3_json(d) == pol.get("sha3") and d.get("id") == pol.get("id")
                                         and d.get("language") == pol.get("language"))
    if run.get("scope_document") is not None:
        d = _obj(run["scope_document"])
        checks["scope_hash_matches"] = (_sha3_json(d) == scope.get("sha3") and d.get("scope") == scope.get("id")
                                        and d.get("version") == scope.get("version"))
    return bool(scope.get("override"))


def mutation_score(gate):
    """killed / (total - equivalent) from the signed mutation_gate, or None when the bundle has no usable gate."""
    if not isinstance(gate, dict):
        return None
    try:
        killed, total = int(gate["killed"]), int(gate["total_mutants"])
        eq = len(gate.get("equivalent_mutants") or [])
    except (KeyError, TypeError, ValueError):
        return None
    judged = total - eq
    return (killed / judged) if judged > 0 and 0 <= killed <= judged else None


def _policy(b, policy, checks):
    """Relying-party policy over signed fields (only meaningful once the signature checks pass)."""
    gate = b.get("mutation_gate")
    if policy.get("min_mutation_score") is not None:
        score = mutation_score(gate)
        checks["policy_mutation_score"] = score is not None and score >= policy["min_mutation_score"]
    if policy.get("max_equivalent") is not None:
        eq = len((gate or {}).get("equivalent_mutants") or []) if isinstance(gate, dict) else None
        checks["policy_max_equivalent"] = eq is not None and eq <= policy["max_equivalent"]
    if policy.get("min_mutants") is not None:
        try:
            n = int((gate or {}).get("total_mutants", -1)) - len((gate or {}).get("equivalent_mutants") or [])
        except (TypeError, ValueError, AttributeError):
            n = -1
        checks["policy_min_mutants"] = n >= policy["min_mutants"]
    if policy.get("base_commit"):
        got = str(_obj(_obj(b.get("subject")).get("base")).get("git_commit") or "").lower()
        want = policy["base_commit"].lower()
        checks["policy_base_commit"] = len(want) >= 7 and got.startswith(want)
    return all(v is True for k, v in checks.items() if k.startswith("policy_"))


def verify_bundle(data, trusted, any_verdict=False, allow_scope_override=False, require_scope=None, policy=None):
    if not isinstance(data, dict):
        return False, {"record_is_object": False}
    run = data if "bundle" in data else {"bundle": data}
    b = run["bundle"]
    if not isinstance(b, dict):
        return False, {"bundle_is_object": False}
    checks = {}
    version = b.get("bundle_version")
    checks["known_bundle_version"] = version in KNOWN_VERSIONS
    sig = _obj(b.get("signature"))
    checks["signed"] = sig.get("status") == "SIGNED"
    try:
        pk = base64.b64decode(sig["public_key_b64"])
        checks["signer_pinned"] = fp(pk) in trusted
        from pqcrypto.sign import ml_dsa_65
        body = {k: v for k, v in b.items() if k != "signature"}
        msg = SIG_DOMAIN + hashlib.sha3_256(canonical_json(body)).hexdigest().encode()
        ml_dsa_65.verify(pk, msg, base64.b64decode(sig["signature_b64"]))
        checks["ml_dsa_65_signature_over_bundle"] = True
    except Exception:
        checks.setdefault("signer_pinned", False)
        checks["ml_dsa_65_signature_over_bundle"] = False
    inv, pl = run.get("inventory"), run.get("plan")
    if inv is not None:
        checks["inventory_hash_matches"] = hashlib.sha3_256(canonical_json(inv)).hexdigest() == b.get("inventory_hash")
    if pl is not None:
        checks["plan_hash_matches"] = hashlib.sha3_256(canonical_json(pl)).hexdigest() == b.get("plan_hash")
    if inv is not None and pl is not None:
        fs, st = _obj(inv).get("findings"), _obj(pl).get("steps")
        fs, st = (fs if isinstance(fs, list) else []), (st if isinstance(st, list) else [])
        leaves = [canonical_json(f) for f in fs] + [canonical_json(x) for x in st]
        if version in ("1.1", "1.2"):
            inf = run.get("inference", [])
            inf = inf if isinstance(inf, list) else []
            checks["inference_leaf_count_matches"] = len(inf) == b.get("inference_leaf_count")
            leaves += [canonical_json(i) for i in inf]
        checks["merkle_root_recomputed_matches"] = merkle_root(leaves) == b.get("merkle_root")
    overridden = _check_eligibility(run, b, checks) if version == "1.2" else False
    authentic = all(v is True for v in checks.values())
    checks["verdict"] = b.get("verdict")
    if require_scope:
        checks["required_scope_matches"] = (version == "1.2" and str(
            _obj(_obj(b.get("eligibility")).get("scope")).get("sha3", "")).lower() == require_scope.lower())
    authentic = authentic and checks.get("required_scope_matches", True)
    if version == "1.2":
        checks["scope_override"] = overridden
    policy_ok = _policy(b, policy or {}, checks)
    ok = authentic and policy_ok and (any_verdict or str(b.get("verdict", "")).startswith("SHIP")) \
        and (allow_scope_override or not overridden)
    return ok, checks


def verify_anchor(anchor, evidence, trusted):
    from pqcrypto.sign import ml_dsa_65, slh_dsa_sha2_128f
    digest = hashlib.sha3_256(evidence).hexdigest()
    label = anchor.get("label", "")
    expected = f"AEGIS-REANCHOR-1|{digest}|{anchor.get('anchored_at_utc')}|{label}".encode()
    checks = {"evidence_hash_matches": digest == anchor.get("evidence_sha3_256"),
              "payload_binds_evidence": "|" not in label and anchor.get("payload", "").encode() == expected}
    for name, alg, field in (("ml_dsa_65", ml_dsa_65, "ml_dsa_65"), ("slh_dsa", slh_dsa_sha2_128f, "slh_dsa_sha2_128f")):
        try:
            pk = base64.b64decode(anchor[field]["public_key_b64"])
            checks[f"{name}_key_trusted"] = fp(pk) in trusted
            alg.verify(pk, expected, base64.b64decode(anchor[field]["signature_b64"]))
            checks[f"{name}_valid"] = True
        except Exception:
            checks.setdefault(f"{name}_key_trusted", False)
            checks[f"{name}_valid"] = False
    return all(checks.values()), checks


REANCHOR3_DOMAIN = b"AEGIS-REANCHOR-ARTIFACT-3\n"


def _parse_utc(s):
    import datetime
    d = datetime.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    if d.tzinfo is None:
        raise ValueError("timestamp without timezone")
    return d


def verify_reanchor_artifact(record, artifact, trusted, classical_trusted, not_after=None):
    """Anchor format 3. Every check is recomputed; a missing field is a failure, never a skip."""
    from pqcrypto.sign import ml_dsa_65, slh_dsa_sha2_128f
    checks = {}
    st = record.get("statement") if isinstance(record, dict) else None
    if not isinstance(st, dict):
        return False, {"format_3": False}
    art, cl, tr = st.get("artifact"), st.get("classical"), st.get("trust_root")
    art, cl, tr = (x if isinstance(x, dict) else {} for x in (art, cl, tr))
    if not isinstance(record.get("payload"), str):
        checks["payload_is_string"] = False
    checks["format_3"] = record.get("anchor_version") == "3" and st.get("anchor_version") == "3"
    try:
        msg = REANCHOR3_DOMAIN + hashlib.sha3_256(canonical_json(st)).hexdigest().encode()
    except (TypeError, ValueError):
        return False, {"format_3": False, "statement_serializable": False}
    checks["payload_recomputed_matches"] = str(record.get("payload")).encode() == msg
    checks["artifact_hash_matches"] = (art.get("sha3_256") == hashlib.sha3_256(artifact).hexdigest()
                                       and art.get("sha256") == hashlib.sha256(artifact).hexdigest()
                                       and art.get("bytes") == len(artifact))
    for name, alg, field, tr_key in (("ml_dsa_65", ml_dsa_65, "ml_dsa_65", "ml_dsa_65_key_id"),
                                     ("slh_dsa", slh_dsa_sha2_128f, "slh_dsa_sha2_128f", "slh_dsa_sha2_128f_key_id")):
        try:
            pk = base64.b64decode(record[field]["public_key_b64"])
            checks[f"{name}_key_pinned"] = fp(pk) in trusted
            checks[f"{name}_key_bound_in_statement"] = fp(pk) == tr.get(tr_key)
            alg.verify(pk, msg, base64.b64decode(record[field]["signature_b64"]))
            checks[f"{name}_valid"] = True
        except Exception:
            checks.setdefault(f"{name}_key_pinned", False)
            checks.setdefault(f"{name}_key_bound_in_statement", False)
            checks[f"{name}_valid"] = False
    # The old classical signature: recheck it here, independent of what the signer claims.
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        cpk, csig = base64.b64decode(cl["public_key_b64"]), base64.b64decode(cl["signature_b64"])
        checks["classical_algorithm_ed25519"] = cl.get("algorithm") == "Ed25519" and cl.get("signed_message") == "exact artifact bytes"
        checks["classical_key_fingerprint_bound"] = fp(cpk) == cl.get("key_fingerprint_sha3_256")
        checks["classical_key_pinned"] = fp(cpk) in classical_trusted
        checks["classical_signature_hash_bound"] = hashlib.sha3_256(csig).hexdigest() == cl.get("signature_sha3_256")
        Ed25519PublicKey.from_public_bytes(cpk).verify(csig, artifact)
        checks["classical_signature_still_valid"] = True
    except Exception:
        for k in ("classical_algorithm_ed25519", "classical_key_fingerprint_bound", "classical_key_pinned",
                  "classical_signature_hash_bound"):
            checks.setdefault(k, False)
        checks["classical_signature_still_valid"] = False
    ts = st.get("anchored_at_utc")
    expected_text = (f"From {ts}, the ML-DSA-65 key {tr.get('ml_dsa_65_key_id')} and the SLH-DSA-SHA2-128f key "
                     f"{tr.get('slh_dsa_sha2_128f_key_id')} are the trust root for this artifact. The Ed25519 signature by key "
                     f"{cl.get('key_fingerprint_sha3_256')} verified under a pinned key at that time and is kept "
                     "as history; after this time it must not be accepted on its own.")
    checks["trust_root_statement_matches"] = tr.get("from_utc") == ts and tr.get("statement") == expected_text
    if not_after is not None:
        try:
            checks["anchored_not_after_cutoff"] = _parse_utc(ts) <= _parse_utc(not_after)
        except Exception:
            checks["anchored_not_after_cutoff"] = False
    return all(v is True for v in checks.values()), checks


def _is_hex(s, lo, hi):
    return lo <= len(s) <= hi and all(c in "0123456789abcdefABCDEF" for c in s)


class _Usage(Exception):
    pass


def _dispatch(args, trusted, classical, any_verdict, allow_override, require_scope, not_after, policy):
    if len(args) >= 2 and args[0] == "bundle":
        with open(args[1]) as f:
            return verify_bundle(json.load(f), trusted, any_verdict, allow_override, require_scope, policy)
    if len(args) >= 3 and args[0] == "anchor":
        with open(args[1]) as f, open(args[2], "rb") as e:
            return verify_anchor(json.load(f), e.read(), trusted)
    if len(args) >= 3 and args[0] == "reanchor-artifact":
        if len(args) != 3 or any_verdict:
            raise _Usage(f"unexpected arguments for reanchor-artifact: {args[3:]}")
        if not classical:
            raise _Usage("no classical key pinned: pass --classical-trust <fingerprint> or set AEGIS_CLASSICAL_TRUSTED_KEYS")
        with open(args[1]) as f, open(args[2], "rb") as a:
            return verify_reanchor_artifact(json.load(f), a.read(), trusted, classical, not_after)
    return None, None


def main(argv):
    trusted = {t.strip().lower() for t in os.environ.get("AEGIS_TRUSTED_KEYS", "").split(",") if t.strip()}
    classical = {t.strip().lower() for t in os.environ.get("AEGIS_CLASSICAL_TRUSTED_KEYS", "").split(",") if t.strip()}
    args, any_verdict, allow_override, require_scope, not_after, i = [], False, False, None, None, 0
    policy = {}
    while i < len(argv):
        if argv[i] in ("--min-mutation-score", "--max-equivalent", "--min-mutants", "--base-commit"):
            if i + 1 >= len(argv):
                print(f"{argv[i]} needs a value"); return 2
            key = argv[i][2:].replace("-", "_")
            try:
                policy[key] = (float(argv[i + 1]) if key == "min_mutation_score" else
                               argv[i + 1] if key == "base_commit" else int(argv[i + 1]))
            except ValueError:
                print(f"{argv[i]}: invalid value {argv[i + 1]!r}"); return 2
            if key == "min_mutation_score" and not 0 <= policy[key] <= 1:
                print("--min-mutation-score must be between 0 and 1"); return 2
            if key in ("min_mutants", "max_equivalent") and policy[key] < 0:
                print(f"{argv[i]} must not be negative"); return 2
            if key == "base_commit" and not _is_hex(policy[key], 7, 64):
                print("--base-commit must be 7-64 hex characters"); return 2
            i += 2; continue
        if argv[i] in ("--trust", "--classical-trust", "--anchored-not-after", "--require-scope"):
            if i + 1 >= len(argv):
                print(f"{argv[i]} needs a value"); return 2
            v = argv[i + 1]
            if argv[i] == "--trust": trusted.add(v.lower())
            elif argv[i] == "--classical-trust": classical.add(v.lower())
            elif argv[i] == "--require-scope":
                if not _is_hex(v, 64, 64):
                    print("--require-scope must be a 64-hex SHA3-256 scope hash"); return 2
                require_scope = v
            else:
                try:
                    _parse_utc(v)
                except ValueError:
                    print("--anchored-not-after must be an ISO 8601 time with a timezone"); return 2
                not_after = v
            i += 2; continue
        if argv[i] == "--any-verdict":
            any_verdict = True
        elif argv[i] == "--allow-scope-override":
            allow_override = True
        else:
            args.append(argv[i])
        i += 1
    if not trusted:
        print("no trusted signer pinned: pass --trust <fingerprint> or set AEGIS_TRUSTED_KEYS"); return 2
    if policy and (not args or args[0] != "bundle"):
        print("policy flags apply to bundles only"); return 2
    try:
        ok, checks = _dispatch(args, trusted, classical, any_verdict, allow_override, require_scope, not_after, policy)
    except _Usage as e:
        print(e); return 2
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError) as e:
        # A malformed record never produces a traceback: it fails, with the error type only.
        ok, checks = False, {"record_well_formed": False, "error": type(e).__name__}
    if checks is None:
        print(__doc__); return 2
    print(json.dumps(checks, indent=2)); print("VERIFIED" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
