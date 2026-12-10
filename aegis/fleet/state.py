"""Fleet state folded from ledger entries (fleet planner design, sections 3, 5, 6 and 7). Pure: no I/O, no clock.

Entry `data` shapes. Every writer must use exactly these:
  edge_suggested / edge_confirmed / edge_rejected  {"verifier": id, "signer": id}; edge_suggested also has
                  "evidence": [{"kind", "file", "line"}, ...] (at most 20 items, strings at most 200 characters)
  key_collected   {"signer": id, "ed25519": hex, "ml_dsa": hex}
  pr_opened       {"service": id, "kind": "code" | "mode" | "peer_keys", "url": str, "branch": str, "mode"?: MODE,
                   "head_sha"?: str}  (head_sha: the branch commit pushed or found; the lease for the next re-push)
  pr_merged / pr_closed  {"url": str}
  hold            {"service": id, "reasons": [str, ...], "head": str}  (head: the repo commit the attempt ran on)
  mode_confirmed  {"service": id, "mode": MODE, "manual": bool, "peer_keys_sha3": hex | None, "out_of_order": bool}
  override        {"signer": id, "what": "external-verifiers", "reason": str}
  graph_ack       {"graph_sha3": hex}
  claim           {"service": id, "claim_id": str, "holder_id": str, "head": str, "items": [id, ...],
                   "not_ready": [{"id", "reason"}, ...], "expires_utc": ISO 8601}  (an external agent's lease on a
                   service, local mode: fleet claim design)
  item_result     {"service": id, "claim_id": str, "item": id, "head": str, "verdict": str, "attempt": int | None,
                   "run_record_sha3": hex, "bundle_sha3"?: hex, "signer_fp"?: hex}  (a terminal result of one item)
  code_shipped    {"service": id, "claim_id": str, "head": str, "items": [{"item", "bundle_sha3"}, ...]}
  hold may also carry "claim_id" (it then ends that claim).
Every operator kind (OPERATOR_KINDS, genesis and trust_update included) written by this version also carries
"graph_sha3": manifest.graph_sha3 of the manifest it was signed against (the ledger adds it, for audit); older
entries without it are tolerated. Only GRAPH_ACK_KINDS acknowledge a graph (see graph_sha3 below). genesis and trust_update carry no other planner state. `at_utc` is ISO 8601 (naive means UTC) and becomes epoch seconds.

Folding rules (entries are applied in `seq` order, so the input order does not matter):
- modes: the latest `mode_confirmed` per service. Its timestamp changes only when the mode changes, so a peer-key
  confirmation that repeats the current mode does not restart a signature-lifetime clock. A service never
  confirmed is at `classical`.
- manual: services whose latest `mode_confirmed` has `manual: true`.
- code_pr: only `pr_opened` with kind "code"; `pr_merged` / `pr_closed` apply to that service's latest code URL.
- config_prs: url -> {"url", "service", "kind", "mode"} for every `pr_opened` with kind "mode" or "peer_keys" (mode
  None for peer_keys) not followed by a `pr_merged` / `pr_closed` for that url: the open config pull requests.
- holds: service -> {"reasons": [...], "head": str | None} from its latest `hold`; a later `pr_opened` with kind
  "code" for that service clears it.
- keys: signer -> {ed25519: ml_dsa}; a later `key_collected` for the same Ed25519 key replaces the earlier one.
- peer_keys_confirmed: the latest non-null `peer_keys_sha3` per service, whatever mode the entry carries.
- edges: manifest trust edges, plus ledger-confirmed edges not later rejected (confirm and reject apply in order),
  plus (s, s) for every signer with `self_verifies`. A rejection never removes a manifest edge: the manifest is the
  source of truth. Only edges whose verifier is a manifest service count; an edge entry whose signer is not a
  manifest signer is ignored.
- suggested_open: suggested edges that are not confirmed, rejected, or already an edge. An edge whose verifier is
  NOT a manifest service (suggested or confirmed) stays open until rejected: an unknown verifier never counts as
  safe: it keeps blocking the named signer's sign-hybrid, and is a violation once that signer signs hybrid.
- signed_hybrid_at: service -> epoch of its latest move from below sign-hybrid to sign-hybrid or above (the
  signature-lifetime anchor); dropped when it goes back below sign-hybrid.
- overrides: signer -> reason, for `what == "external-verifiers"`.
- claims: claim_id -> the claim's data plus "ended": a `code_shipped` or `hold` naming that claim_id ends it.
  Expiry needs a clock, so callers check it with `active_claims(state, now)`.
- item_results: (service, claim_id) -> {item: verdict}, the latest per item.
- code_shipped: service -> head of its latest `code_shipped`; it also clears that service's hold.
- graph_sha3: the acknowledged manifest graph, the "graph_sha3" of the latest genesis / trust_update / graph_ack
  (GRAPH_ACK_KINDS) that carries one; None if none does. A routine operator entry (confirm, key, edge, override)
  records the graph but is not a review, and a writer-kind entry never counts, so automation (MCP) cannot
  acknowledge a manifest graph change.
- out_of_order: per service, the `mode_confirmed` entry flagged `out_of_order` that set (or re-confirmed) its
  current mode, as {seq, service, mode, previous_mode, at}. It is dropped when a later entry changes that service's
  mode. Recorded information only: the planner derives violations from current-state invariants, not this flag.
"""
import datetime
from dataclasses import dataclass, field

MODES = ("classical", "accept-both", "sign-hybrid", "hybrid-only")
# Entry kinds only an operator key may sign (the ledger enforces it; defined here so this module stays import-free).
OPERATOR_KINDS = frozenset({"genesis", "trust_update", "edge_confirmed", "edge_rejected", "key_collected",
                            "mode_confirmed", "override", "graph_ack"})
# Operator kinds whose graph_sha3 is an acknowledgement of the manifest graph (a deliberate review), not just audit.
GRAPH_ACK_KINDS = frozenset({"genesis", "trust_update", "graph_ack"})


def rank(mode):
    return MODES.index(mode)


@dataclass
class FleetState:
    modes: dict = field(default_factory=dict)
    manual: set = field(default_factory=set)
    code_pr: dict = field(default_factory=dict)
    config_prs: dict = field(default_factory=dict)
    holds: dict = field(default_factory=dict)
    keys: dict = field(default_factory=dict)
    peer_keys_confirmed: dict = field(default_factory=dict)
    edges: set = field(default_factory=set)
    rejected: set = field(default_factory=set)
    suggested_open: set = field(default_factory=set)
    overrides: dict = field(default_factory=dict)
    out_of_order: list = field(default_factory=list)
    signed_hybrid_at: dict = field(default_factory=dict)
    claims: dict = field(default_factory=dict)
    item_results: dict = field(default_factory=dict)
    code_shipped: dict = field(default_factory=dict)
    graph_sha3: str | None = None


def epoch(at_utc):
    t = datetime.datetime.fromisoformat(at_utc)
    if t.tzinfo is None:
        t = t.replace(tzinfo=datetime.timezone.utc)
    return t.timestamp()


def _edge(fleet, d):
    v, s = d.get("verifier"), d.get("signer")
    # An entry naming a signer that is not a manifest signer is dropped: there is no step of it to block. A verifier
    # outside the manifest is kept (see suggested_open), so an unknown verifier still blocks its signer.
    if isinstance(v, str) and v and s in fleet.services and "signer" in fleet.services[s].roles:
        return (v, s)
    return None


def active_claims(st, now):
    """claim_id -> claim for claims not ended and not expired at `now` (epoch seconds)."""
    return {cid: c for cid, c in st.claims.items() if not c["ended"] and epoch(c["expires_utc"]) > now}


def state_from_ledger(entries, fleet):
    st = FleetState()
    confirmed, suggested = set(), set()
    code_url = {}  # service -> its latest code pull request URL
    ooo = {}
    for e in sorted(entries, key=lambda e: e["seq"]):
        kind, d = e["kind"], e.get("data") or {}
        if kind in GRAPH_ACK_KINDS and isinstance(d.get("graph_sha3"), str):
            st.graph_sha3 = d["graph_sha3"]
        if kind in ("edge_suggested", "edge_confirmed", "edge_rejected"):
            edge = _edge(fleet, d)
            if edge is None:
                continue
            if kind == "edge_suggested":
                suggested.add(edge)
            elif kind == "edge_confirmed":
                confirmed.add(edge)
                st.rejected.discard(edge)
            else:
                st.rejected.add(edge)
                confirmed.discard(edge)
        elif kind == "key_collected":
            st.keys.setdefault(d["signer"], {})[d["ed25519"]] = d["ml_dsa"]
        elif kind == "pr_opened":
            if d.get("kind") == "code":
                code_url[d["service"]] = d["url"]
                st.code_pr[d["service"]] = "open"
                st.holds.pop(d["service"], None)
            elif d.get("kind") in ("mode", "peer_keys"):
                st.config_prs[d["url"]] = {"url": d["url"], "service": d["service"], "kind": d["kind"],
                                           "mode": d.get("mode") if d["kind"] == "mode" else None}
        elif kind in ("pr_merged", "pr_closed"):
            st.config_prs.pop(d.get("url"), None)
            for sid, url in code_url.items():
                if url == d.get("url"):
                    st.code_pr[sid] = "merged" if kind == "pr_merged" else "closed"
        elif kind == "hold":
            st.holds[d["service"]] = {"reasons": list(d.get("reasons") or []), "head": d.get("head")}
            if d.get("claim_id") in st.claims:
                st.claims[d["claim_id"]]["ended"] = True
        elif kind == "claim":
            st.claims[d["claim_id"]] = {**d, "ended": False}
        elif kind == "item_result":
            st.item_results.setdefault((d["service"], d["claim_id"]), {})[d["item"]] = d["verdict"]
        elif kind == "code_shipped":
            st.code_shipped[d["service"]] = d["head"]
            st.holds.pop(d["service"], None)
            if d.get("claim_id") in st.claims:
                st.claims[d["claim_id"]]["ended"] = True
        elif kind == "mode_confirmed":
            sid, mode = d["service"], d["mode"]
            rank(mode)  # unknown modes fail loudly
            prev = st.modes.get(sid, ("classical", None))[0]
            if sid not in st.modes or prev != mode:
                st.modes[sid] = (mode, epoch(e["at_utc"]))
            if rank(mode) < rank("sign-hybrid"):
                st.signed_hybrid_at.pop(sid, None)
            elif rank(prev) < rank("sign-hybrid"):
                st.signed_hybrid_at[sid] = epoch(e["at_utc"])
            if prev != mode:
                ooo.pop(sid, None)
            if d.get("out_of_order") and sid not in ooo:
                ooo[sid] = {"seq": e["seq"], "service": sid, "mode": mode, "previous_mode": prev,
                            "at": epoch(e["at_utc"])}
            if d.get("manual"):
                st.manual.add(sid)
            else:
                st.manual.discard(sid)
            if d.get("peer_keys_sha3"):
                st.peer_keys_confirmed[sid] = d["peer_keys_sha3"]
        elif kind == "override":
            if d.get("what") == "external-verifiers":
                st.overrides[d["signer"]] = d.get("reason", "")
    edges = {(t.verifier, t.signer) for t in fleet.trust}
    edges |= {e for e in confirmed - st.rejected if e[0] in fleet.services}
    edges |= {(s.id, s.id) for s in fleet.services.values() if "signer" in s.roles and s.self_verifies}
    st.edges = edges
    unknown = {e for e in suggested | confirmed if e[0] not in fleet.services}
    st.suggested_open = (suggested - confirmed - st.rejected - edges) | (unknown - st.rejected)
    st.out_of_order = sorted(ooo.values(), key=lambda x: x["seq"])
    return st
