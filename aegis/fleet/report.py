"""JSON documents for fleet status and plan, shared by `aegis fleet` and the MCP tools (one definition of the shape)."""
from .manifest import graph_sha3
from .planner import graph_changed


def action_dict(x):
    return {"service": x.service, "kind": x.kind, "target_mode": x.target_mode, "allowed": x.allowed,
            "blocked_by": list(x.blocked_by)}


def plan_doc(fleet, actions):
    return {"fleet": fleet.name, "actions": [action_dict(x) for x in actions]}


def status_doc(fleet, st, actions, refreshed):
    """The `aegis fleet status --json` document. st: the folded state; actions: the plan; refreshed: executor.refresh."""
    services = []
    for sid in sorted(fleet.services):
        mine = [x for x in actions if x.service == sid and x.kind != "violation"]
        blocked = []
        for x in mine:
            blocked += [r for r in x.blocked_by if r not in blocked]
        services.append({"id": sid, "mode": st.modes.get(sid, ("classical", None))[0], "manual": sid in st.manual,
                         "code_pr": st.code_pr.get(sid),
                         "hold": st.holds[sid]["reasons"] if sid in st.holds else None, "blocked_by": blocked,
                         "next": [action_dict(x) for x in mine]})
    return {"fleet": fleet.name,
            "graph": {"sha3": graph_sha3(fleet), "acknowledged": st.graph_sha3, "changed": graph_changed(fleet, st)},
            "violations": [{"service": x.service, "reason": x.blocked_by[0]} for x in actions if x.kind == "violation"],
            "services": services, "suggested_edges": [list(e) for e in sorted(st.suggested_open)],
            "pull_requests": refreshed}
