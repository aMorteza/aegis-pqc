"""Deterministic unlock rules for the fleet rollout (fleet planner design, sections 3, 5 and 6).

Pure: no I/O, no clock (`now` is passed in), no randomness. `plan()` lists every candidate action, allowed or
blocked, for every step a service has not reached yet, so status can show what blocks each later step:
  code         a Python service with no open or merged code pull request (non-Python services are manual);
  mode         every mode above the current one: signers go accept-both -> sign-hybrid -> hybrid-only,
               verifier-only services skip sign-hybrid;
  peer_keys    a verifier whose current peer-key file differs from the confirmed one (emitted only when allowed);
  violation    an out-of-order confirmation whose broken rules still hold now.
Order: violations, then stage (code, accept-both, peer_keys, sign-hybrid, hybrid-only), then services with the
verifier role before the others, then service id. `blocked_by` reasons come in a fixed rule order, per-peer
reasons sorted by peer id.

A held service's code action stays allowed (it is the retry; Task 8 skips it while the repo head is unchanged).
Its own mode actions carry "held: <reasons joined by '; '>" while it is held, and "violation at <id>" while it
has an active violation. A signer's sign-hybrid carries "violation at <V>" for each verifier V with one, and a verifier's
hybrid-only carries "violation at <S>" for each trusted signer S with one. Code and peer_keys actions are never
blocked by a violation: they are how it gets fixed.
"""
import hashlib
from dataclasses import dataclass

from ..attest import canonical_json
from .state import rank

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


def _accept_both(fleet, state, sid):
    manual = fleet.services[sid].language.lower() != "python"
    return [] if manual or state.code_pr.get(sid) == "merged" else ["code pull request not merged"]


def _sign_hybrid(fleet, state, sid, live, viol):
    out = []
    if live and _r(state, sid) < AB:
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
        if live and v in state.holds:
            out.append(f"verifier {v} held")
        if live and v in viol:
            out.append(f"violation at {v}")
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


def _hybrid_only(fleet, state, sid, now, live, viol):
    out = []
    if live and _r(state, sid) < AB:
        out.append(f"{sid} below accept-both")
    if _is_signer(fleet, sid) and _r(state, sid) < SH:
        out.append(f"{sid} not at sign-hybrid")
    for s in _trusted(state, sid):
        if _r(state, s) < SH:
            if s != sid:
                out.append(f"signer {s} not at sign-hybrid")
        elif now < state.modes[s][1] + fleet.services[s].max_signature_lifetime_s:
            out.append(f"signature lifetime of {s} not elapsed")
        if live and s != sid and s in viol:
            out.append(f"violation at {s}")
    out += [f"open suggested edge {s}" for v, s in sorted(state.suggested_open) if v == sid]
    return out


def _breaches(fleet, state, sid, now):
    """Unlock rules that `sid`'s current mode breaks now: its own prerequisites, and those of its peers on it."""
    m = _r(state, sid)
    out = []
    if m >= AB:
        out += _accept_both(fleet, state, sid)
    if m >= SH and _is_signer(fleet, sid):
        out += _sign_hybrid(fleet, state, sid, False, {})
    if m >= HO:
        out += _hybrid_only(fleet, state, sid, now, False, {})
    if m < AB:
        out += [f"signer {s} at {_mode(state, s)} needs {sid} at accept-both"
                for s in _trusted(state, sid) if s != sid and _r(state, s) >= SH]
    if m < SH:
        out += [f"verifier {v} at hybrid-only needs {sid} at sign-hybrid"
                for v in _verifiers(state, sid) if v != sid and _r(state, v) >= HO]
    return list(dict.fromkeys(out))


def _sequence(fleet, sid):
    if _is_signer(fleet, sid):
        return ("accept-both", "sign-hybrid", "hybrid-only")
    return ("accept-both", "hybrid-only")


def plan(fleet, state, now):
    viol = {}
    for e in state.out_of_order:
        sid = e["service"]
        if sid in fleet.services:
            broken = _breaches(fleet, state, sid, now)
            if broken:
                viol[sid] = f"{sid} confirmed at {_mode(state, sid)} out of order: " + "; ".join(broken)
    keyed = [((-1, 0, sid), Action(sid, "violation", _mode(state, sid), (text,))) for sid, text in viol.items()]
    for sid in sorted(fleet.services):
        svc = fleet.services[sid]
        role = 0 if "verifier" in svc.roles else 1
        own = [f"held: {'; '.join(state.holds[sid]['reasons'])}"] if sid in state.holds else []
        if svc.language.lower() == "python" and state.code_pr.get(sid) in (None, "closed"):
            keyed.append(((_STAGE["code"], role, sid), Action(sid, "code", None, ())))
        for target in _sequence(fleet, sid):
            if rank(target) <= _r(state, sid):
                continue
            if target == "accept-both":
                reasons = _accept_both(fleet, state, sid)
            elif target == "sign-hybrid":
                reasons = _sign_hybrid(fleet, state, sid, True, viol)
            else:
                reasons = _hybrid_only(fleet, state, sid, now, True, viol)
            reasons += own + ([f"violation at {sid}"] if sid in viol else [])
            keyed.append(((_STAGE[target], role, sid), Action(sid, "mode", target, tuple(reasons))))
        if (_trusted(state, sid) and peer_key_map(fleet, state, sid)
                and state.peer_keys_confirmed.get(sid) != peer_keys_sha3(fleet, state, sid)):
            keyed.append(((_STAGE["peer_keys"], role, sid), Action(sid, "peer_keys", None, ())))
    return [a for _, a in sorted(keyed, key=lambda x: x[0])]
