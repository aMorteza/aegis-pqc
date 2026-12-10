"""Deterministic unlock rules for the fleet rollout (fleet planner design, sections 3, 5 and 6).

Pure: no I/O, no clock (`now` is passed in), no randomness. `plan()` lists every candidate action, allowed or
blocked, for every step a service has not reached yet, so status can show what blocks each later step:
  code         a Python service with no open or merged code pull request and no `code_shipped` (local-mode claim
               result); non-Python services are manual;
  mode         every mode above the current one: signers go accept-both -> sign-hybrid -> hybrid-only,
               verifier-only services skip sign-hybrid;
  peer_keys    a verifier whose current peer-key file differs from the confirmed one (blocked only by the graph rule);
  violation    one per breached current-state invariant, recomputed on every call (the ledger's out_of_order flag
               is recorded information only), so it clears by itself once the invariant holds again:
    I1  a signer S at sign-hybrid or above: its key is collected, and every verifier V of S (self edge included)
        is at accept-both or above, not held, with peer keys confirmed and current; no open suggested edge names
        S (a verifier outside the manifest included);
    I2  a verifier V at hybrid-only: every signer S it trusts is at sign-hybrid or above, and V's hybrid-only
        confirmation came at least S's max_signature_lifetime after S's sign-hybrid confirmation; this timing
        breach clears once `now` reaches S's sign-hybrid time plus that lifetime (the risk window has passed).
Order: violations (by service, then rule order), then stage (code, accept-both, peer_keys, sign-hybrid,
hybrid-only), then services with the verifier role before the others, then service id. `blocked_by` reasons come
in a fixed rule order, per-peer reasons sorted by peer id.

A held service's code action stays allowed (it is the retry; Task 8 skips it while the repo head is unchanged).
Its own mode actions carry "held: <reasons joined by '; '>" while it is held. "violation at <X>" goes on X's own
mode actions, on the sign-hybrid of each signer X verifies, and on the hybrid-only of each verifier that trusts X;
a violation is not counted against the one action that fixes it (a signer's sign-hybrid, for
"signer <S> not at sign-hybrid while <V> rejects classical"). Code and peer_keys actions are never blocked by a
violation: they are how one gets fixed.

Graph rule: the manifest graph (manifest.graph_sha3: services, roles, keys, lifetimes, external_verifiers,
self_verifies, trust edges) is bound by the latest genesis / trust_update / graph_ack (state.graph_sha3); other
operator entries record the graph for audit only. When the current manifest's
graph differs, every mode and peer_keys action also carries GRAPH_CHANGED (last), so deleting an edge or shortening a
lifetime cannot silently unlock a step; code actions are unaffected. A ledger with no recorded graph (entries
written before graph_sha3 existed) is not checked.
"""
import hashlib
from dataclasses import dataclass

from ..attest import canonical_json
from .manifest import graph_sha3
from .state import rank

GRAPH_CHANGED = "manifest graph changed since it was last acknowledged — review and run `aegis fleet ack-graph`"

AB, SH, HO = rank("accept-both"), rank("sign-hybrid"), rank("hybrid-only")
_STAGE = {"code": 0, "accept-both": 1, "peer_keys": 2, "sign-hybrid": 3, "hybrid-only": 4}


@dataclass(frozen=True)
class Action:
    service: str
    kind: str
    target_mode: str | None
    blocked_by: tuple = ()

    @property
    def allowed(self):
        return not self.blocked_by


def _mode(state, sid):
    return state.modes.get(sid, ("classical", None))[0]


def _r(state, sid):
    return rank(_mode(state, sid))


def _trusted(state, verifier):
    return sorted(s for v, s in state.edges if v == verifier)


def _verifiers(state, signer):
    return sorted(v for v, s in state.edges if s == signer)


def _is_signer(fleet, sid):
    return "signer" in fleet.services[sid].roles


def _key_collected(fleet, state, signer):
    have = state.keys.get(signer, {})
    return all(k in have for k in fleet.services[signer].signer_ed25519_public_keys)


def peer_key_map(fleet, state, verifier):
    """{ed25519 hex: ml-dsa hex} for every manifest key of every signer `verifier` trusts that has a collected key."""
    out = {}
    for s in _trusted(state, verifier):
        have = state.keys.get(s, {})
        for ed in fleet.services[s].signer_ed25519_public_keys:
            if ed in have:
                out[ed] = have[ed]
    return dict(sorted(out.items()))


def peer_keys_sha3(fleet, state, verifier):
    return hashlib.sha3_256(canonical_json(peer_key_map(fleet, state, verifier))).hexdigest()


def _peer_keys_problem(fleet, state, verifier):
    confirmed = state.peer_keys_confirmed.get(verifier)
    if confirmed is None:
        return "not confirmed"
    if confirmed != peer_keys_sha3(fleet, state, verifier):
        return "stale"
    return None


def _violations(fleet, state, now):
    """[(service, reason, fixing action or None)] for every breached invariant (I1, I2)."""
    out = []
    for s in sorted(fleet.services):
        if not _is_signer(fleet, s) or _r(state, s) < SH:
            continue
        if not _key_collected(fleet, state, s):
            out.append((s, f"key not collected while {s} signs hybrid", None))
        for v in _verifiers(state, s):
            if _r(state, v) < AB:
                out.append((s, f"verifier {v} below accept-both while {s} signs hybrid", None))
            if v in state.holds:
                out.append((s, f"verifier {v} held while {s} signs hybrid", None))
            problem = _peer_keys_problem(fleet, state, v)
            if problem:
                out.append((s, f"verifier {v} peer keys {problem} while {s} signs hybrid", None))
        out += [(s, f"open suggested edge {v} while {s} signs hybrid", None)
                for v, ss in sorted(state.suggested_open) if ss == s]
    for v in sorted(fleet.services):
        if _r(state, v) < HO:
            continue
        for s in _trusted(state, v):
            if _r(state, s) < SH:
                out.append((v, f"signer {s} not at sign-hybrid while {v} rejects classical", (s, "sign-hybrid")))
            elif state.modes[v][1] < now < state.signed_hybrid_at[s] + fleet.services[s].max_signature_lifetime_s:
                out.append((v, f"{v} rejected classical before {s}'s signature lifetime elapsed", None))
    return out


def _violation_at(viol, x, action):
    """["violation at <x>"] if x has a violation that `action` (service, target) does not itself fix."""
    return [f"violation at {x}"] if any(fix != action for fix in viol.get(x, ())) else []


def _accept_both(fleet, state, sid):
    manual = fleet.services[sid].language.lower() != "python"
    return [] if manual or state.code_pr.get(sid) == "merged" else ["code pull request not merged"]


def _sign_hybrid(fleet, state, sid, viol):
    out = []
    if _r(state, sid) < AB:
        out.append(f"{sid} below accept-both")
    if not _key_collected(fleet, state, sid):
        out.append("key not collected")
    for v in _verifiers(state, sid):
        if v == sid:
            continue
        if _r(state, v) < AB:
            out.append(f"verifier {v} below accept-both")
        problem = _peer_keys_problem(fleet, state, v)
        if problem:
            out.append(f"verifier {v} peer keys {problem}")
        if v in state.holds:
            out.append(f"verifier {v} held")
        out += _violation_at(viol, v, (sid, "sign-hybrid"))
    # unknown (non-manifest) verifiers included: they block until rejected
    out += [f"open suggested edge {v}" for v, s in sorted(state.suggested_open) if s == sid]
    if fleet.services[sid].external_verifiers == "unknown" and sid not in state.overrides:
        out.append("external verifiers unknown")
    trusted = _trusted(state, sid)
    if trusted:
        # its own verify() raises at sign-hybrid without the PQC key of every signer it trusts
        out += [f"signer {t} key not collected" for t in trusted if t != sid and not _key_collected(fleet, state, t)]
        problem = _peer_keys_problem(fleet, state, sid)
        if problem:
            out.append(f"peer keys {problem}")
    return out


def _hybrid_only(fleet, state, sid, now, viol):
    out = []
    if _r(state, sid) < AB:
        out.append(f"{sid} below accept-both")
    if _is_signer(fleet, sid) and _r(state, sid) < SH:
        out.append(f"{sid} not at sign-hybrid")
    for s in _trusted(state, sid):
        if _r(state, s) < SH:
            if s != sid:
                out.append(f"signer {s} not at sign-hybrid")
        elif now < state.signed_hybrid_at[s] + fleet.services[s].max_signature_lifetime_s:
            out.append(f"signature lifetime of {s} not elapsed")
        if s != sid:
            out += _violation_at(viol, s, (sid, "hybrid-only"))
    out += [f"open suggested edge {s}" for v, s in sorted(state.suggested_open) if v == sid]
    return out


def _sequence(fleet, sid):
    if _is_signer(fleet, sid):
        return ("accept-both", "sign-hybrid", "hybrid-only")
    return ("accept-both", "hybrid-only")


def graph_changed(fleet, state):
    """True when the manifest graph differs from the acknowledged one (None: not checked)."""
    return state.graph_sha3 is not None and state.graph_sha3 != graph_sha3(fleet)


def plan(fleet, state, now):
    graph = [GRAPH_CHANGED] if graph_changed(fleet, state) else []
    found = _violations(fleet, state, now)
    viol = {}
    for sid, _, fix in found:
        viol.setdefault(sid, []).append(fix)
    keyed = [((-1, 0, sid, i), Action(sid, "violation", _mode(state, sid), (reason,)))
             for i, (sid, reason, _) in enumerate(found)]
    for sid in sorted(fleet.services):
        svc = fleet.services[sid]
        role = 0 if "verifier" in svc.roles else 1
        held = [f"held: {'; '.join(state.holds[sid]['reasons'])}"] if sid in state.holds else []
        if svc.language.lower() == "python" and state.code_pr.get(sid) in (None, "closed") \
                and sid not in state.code_shipped:
            keyed.append(((_STAGE["code"], role, sid, 0), Action(sid, "code", None, ())))
        for target in _sequence(fleet, sid):
            if rank(target) <= _r(state, sid):
                continue
            if target == "accept-both":
                reasons = _accept_both(fleet, state, sid)
            elif target == "sign-hybrid":
                reasons = _sign_hybrid(fleet, state, sid, viol)
            else:
                reasons = _hybrid_only(fleet, state, sid, now, viol)
            reasons += held + _violation_at(viol, sid, (sid, target)) + graph
            keyed.append(((_STAGE[target], role, sid, 0), Action(sid, "mode", target, tuple(reasons))))
        if (_trusted(state, sid) and peer_key_map(fleet, state, sid)
                and state.peer_keys_confirmed.get(sid) != peer_keys_sha3(fleet, state, sid)):
            keyed.append(((_STAGE["peer_keys"], role, sid, 0), Action(sid, "peer_keys", None, tuple(graph))))
    return [a for _, a in sorted(keyed, key=lambda x: x[0])]
