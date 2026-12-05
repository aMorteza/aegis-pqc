"""Fleet planner: state folding and unlock rules (spec section 3, 5, 6)."""
import datetime
import hashlib
import random

import pytest

from aegis.attest import canonical_json
import dataclasses

from aegis.fleet.manifest import Fleet, Service, Trust, graph_sha3
from aegis.fleet.planner import GRAPH_CHANGED, Action, peer_key_map, peer_keys_sha3, plan
from aegis.fleet.state import MODES, rank, state_from_ledger

T0 = 1_800_000_000.0
K1, K2 = "a" * 64, "b" * 64
M1, M2, M3 = "11" * 8, "22" * 8, "33" * 8
SVC_DEFAULTS = dict(repo="git@x:r.git", path=".", language="Python", signer_ed25519_public_keys=(),
                    max_signature_lifetime_s=0, external_verifiers="none", self_verifies=False,
                    mode_config=None, peer_keys_config=None)


def svc(sid, roles, **kw):
    d = dict(SVC_DEFAULTS, id=sid, roles=frozenset(roles))
    if "signer" in roles:
        d.update(signer_ed25519_public_keys=(K1,), max_signature_lifetime_s=3600)
    d.update(kw)
    return Service(**d)


def fleet(services, trust=()):
    return Fleet(version=1, name="f", defaults={}, services={s.id: s for s in services},
                 trust=tuple(Trust(verifier=v, signer=s) for v, s in trust), ledger={})


def iso(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).isoformat()


class L:
    """Builds ledger entries with increasing seq and at_utc."""

    def __init__(self):
        self.entries = []

    def add(self, kind, /, at=T0, **data):
        self.entries.append({"seq": len(self.entries), "at_utc": iso(at), "actor": "t", "kind": kind,
                             "data": data})
        return self

    def merged(self, sid):
        url = f"https://forge/{sid}/{len(self.entries)}"
        self.add("pr_opened", service=sid, kind="code", url=url, branch=f"aegis/{sid}/pqc-staged")
        return self.add("pr_merged", url=url)

    def confirm(self, sid, mode, at=T0, sha3=None, manual=False, ooo=False):
        return self.add("mode_confirmed", at=at, service=sid, mode=mode, manual=manual, peer_keys_sha3=sha3,
                        out_of_order=ooo)

    def key(self, signer, ed=K1, ml=M1):
        return self.add("key_collected", signer=signer, ed25519=ed, ml_dsa=ml)


def h(mapping):
    return hashlib.sha3_256(canonical_json(mapping)).hexdigest()


def rows(actions):
    return [(a.service, a.kind, a.target_mode, a.blocked_by) for a in actions]


def run(f, led, now=T0):
    return rows(plan(f, state_from_ledger(led.entries, f), now))


# Fleet A: signer tok (does not self-verify), verifier api trusts tok.
A = fleet([svc("tok", ["signer"]), svc("api", ["verifier"])], [("api", "tok")])


def ready():
    """Fleet A with both services at accept-both, tok's key collected, api's peer keys confirmed."""
    return (L().merged("tok").merged("api").confirm("tok", "accept-both").key("tok")
            .confirm("api", "accept-both", sha3=h({K1: M1})))


READY_TAIL = [("tok", "mode", "hybrid-only", ("tok not at sign-hybrid",))]

# Fleet B: a lone signer, no verifiers.
B = fleet([svc("tok", ["signer"])])

CASES = [
    ("fresh_fleet_code_allowed", A, L(), T0, [
        ("api", "code", None, ()),
        ("tok", "code", None, ()),
        ("api", "mode", "accept-both", ("code pull request not merged",)),
        ("tok", "mode", "accept-both", ("code pull request not merged",)),
        ("tok", "mode", "sign-hybrid", ("tok below accept-both", "key not collected",
                                        "verifier api below accept-both", "verifier api peer keys not confirmed")),
        ("api", "mode", "hybrid-only", ("api below accept-both", "signer tok not at sign-hybrid")),
        ("tok", "mode", "hybrid-only", ("tok below accept-both", "tok not at sign-hybrid")),
    ]),
    ("held_signer_code_retry_allowed", B,
     L().add("hold", service="tok", reasons=["no SHIP", "verify HOLD"], head="c0ffee"), T0, [
        ("tok", "code", None, ()),
        ("tok", "mode", "accept-both", ("code pull request not merged", "held: no SHIP; verify HOLD")),
        ("tok", "mode", "sign-hybrid", ("tok below accept-both", "key not collected",
                                        "held: no SHIP; verify HOLD")),
        ("tok", "mode", "hybrid-only", ("tok below accept-both", "tok not at sign-hybrid",
                                        "held: no SHIP; verify HOLD")),
    ]),
    ("code_pr_open_no_second_code", B, L().add("pr_opened", service="tok", kind="code", url="u1", branch="b"), T0, [
        ("tok", "mode", "accept-both", ("code pull request not merged",)),
        ("tok", "mode", "sign-hybrid", ("tok below accept-both", "key not collected")),
        ("tok", "mode", "hybrid-only", ("tok below accept-both", "tok not at sign-hybrid")),
    ]),
    ("code_pr_closed_allows_new_code", B,
     L().add("pr_opened", service="tok", kind="code", url="u1", branch="b").add("pr_closed", url="u1"), T0, [
         ("tok", "code", None, ()),
         ("tok", "mode", "accept-both", ("code pull request not merged",)),
         ("tok", "mode", "sign-hybrid", ("tok below accept-both", "key not collected")),
         ("tok", "mode", "hybrid-only", ("tok below accept-both", "tok not at sign-hybrid")),
     ]),
    ("code_merged_accept_both_allowed", B, L().merged("tok"), T0, [
        ("tok", "mode", "accept-both", ()),
        ("tok", "mode", "sign-hybrid", ("tok below accept-both", "key not collected")),
        ("tok", "mode", "hybrid-only", ("tok below accept-both", "tok not at sign-hybrid")),
    ]),
    ("non_code_pr_does_not_count_as_code", B,
     L().add("pr_opened", service="tok", kind="mode", url="u9", branch="b", mode="accept-both")
        .add("pr_merged", url="u9"), T0, [
         ("tok", "code", None, ()),
         ("tok", "mode", "accept-both", ("code pull request not merged",)),
         ("tok", "mode", "sign-hybrid", ("tok below accept-both", "key not collected")),
         ("tok", "mode", "hybrid-only", ("tok below accept-both", "tok not at sign-hybrid")),
     ]),
    ("ready_sign_hybrid_allowed", A, ready(), T0, [
        ("tok", "mode", "sign-hybrid", ()),
        ("api", "mode", "hybrid-only", ("signer tok not at sign-hybrid",)),
    ] + READY_TAIL),
    ("sign_hybrid_key_not_collected", A,
     L().merged("tok").merged("api").confirm("tok", "accept-both").confirm("api", "accept-both"), T0, [
         ("tok", "mode", "sign-hybrid", ("key not collected", "verifier api peer keys not confirmed")),
         ("api", "mode", "hybrid-only", ("signer tok not at sign-hybrid",)),
     ] + READY_TAIL),
    ("sign_hybrid_verifier_below_accept_both", A,
     L().merged("tok").merged("api").confirm("tok", "accept-both").key("tok")
        .confirm("api", "classical", sha3=h({K1: M1})), T0, [
         ("api", "mode", "accept-both", ()),
         ("tok", "mode", "sign-hybrid", ("verifier api below accept-both",)),
         ("api", "mode", "hybrid-only", ("api below accept-both", "signer tok not at sign-hybrid")),
     ] + READY_TAIL),
    ("sign_hybrid_verifier_peer_keys_not_confirmed", A,
     L().merged("tok").merged("api").confirm("tok", "accept-both").key("tok").confirm("api", "accept-both"), T0, [
         ("api", "peer_keys", None, ()),
         ("tok", "mode", "sign-hybrid", ("verifier api peer keys not confirmed",)),
         ("api", "mode", "hybrid-only", ("signer tok not at sign-hybrid",)),
     ] + READY_TAIL),
    # Review Focus 4: a key rotation after the verifier's peer keys were confirmed.
    ("focus4_key_rotation_makes_peer_keys_stale", A, ready().key("tok", ml=M2), T0, [
        ("api", "peer_keys", None, ()),
        ("tok", "mode", "sign-hybrid", ("verifier api peer keys stale",)),
        ("api", "mode", "hybrid-only", ("signer tok not at sign-hybrid",)),
    ] + READY_TAIL),
    ("reconfirmed_peer_keys_unblock_again", A, ready().key("tok", ml=M2).confirm("api", "accept-both",
                                                                              sha3=h({K1: M2})), T0, [
        ("tok", "mode", "sign-hybrid", ()),
        ("api", "mode", "hybrid-only", ("signer tok not at sign-hybrid",)),
    ] + READY_TAIL),
    ("sign_hybrid_verifier_held", A, ready().add("hold", service="api", reasons=["verify path HOLD"]), T0, [
        ("tok", "mode", "sign-hybrid", ("verifier api held",)),
        ("api", "mode", "hybrid-only", ("signer tok not at sign-hybrid", "held: verify path HOLD")),
    ] + READY_TAIL),
    ("external_verifiers_unknown", fleet([svc("tok", ["signer"], external_verifiers="unknown")]),
     L().merged("tok").confirm("tok", "accept-both").key("tok"), T0, [
         ("tok", "mode", "sign-hybrid", ("external verifiers unknown",)),
         ("tok", "mode", "hybrid-only", ("tok not at sign-hybrid",)),
     ]),
    ("external_verifiers_overridden", fleet([svc("tok", ["signer"], external_verifiers="unknown")]),
     L().merged("tok").confirm("tok", "accept-both").key("tok")
        .add("override", signer="tok", what="external-verifiers", reason="audited"), T0, [
         ("tok", "mode", "sign-hybrid", ()),
         ("tok", "mode", "hybrid-only", ("tok not at sign-hybrid",)),
     ]),
    ("external_verifiers_known_is_not_blocking", fleet([svc("tok", ["signer"], external_verifiers="known")]),
     L().merged("tok").confirm("tok", "accept-both").key("tok"), T0, [
         ("tok", "mode", "sign-hybrid", ()),
         ("tok", "mode", "hybrid-only", ("tok not at sign-hybrid",)),
     ]),
    # Review Focus 1: zero confirmed verifiers, but an open suggested edge.
    ("focus1_open_suggested_edge_blocks", fleet([svc("tok", ["signer"]), svc("api2", ["verifier"])]),
     L().merged("tok").confirm("tok", "accept-both").key("tok").merged("api2").confirm("api2", "accept-both")
        .add("edge_suggested", verifier="api2", signer="tok"), T0, [
         ("tok", "mode", "sign-hybrid", ("open suggested edge api2",)),
         # conservative: the suggested verifier must not reject the signer's classical signatures either
         ("api2", "mode", "hybrid-only", ("open suggested edge tok",)),
         ("tok", "mode", "hybrid-only", ("tok not at sign-hybrid",)),
     ]),
    ("rejected_suggestion_does_not_block", fleet([svc("tok", ["signer"]), svc("api2", ["verifier"])]),
     L().merged("tok").confirm("tok", "accept-both").key("tok").merged("api2").confirm("api2", "accept-both")
        .add("edge_suggested", verifier="api2", signer="tok").add("edge_rejected", verifier="api2", signer="tok"),
     T0, [
         ("tok", "mode", "sign-hybrid", ()),
         ("api2", "mode", "hybrid-only", ()),
         ("tok", "mode", "hybrid-only", ("tok not at sign-hybrid",)),
     ]),
    ("confirmed_suggestion_becomes_edge", fleet([svc("tok", ["signer"]), svc("api2", ["verifier"])]),
     L().merged("tok").confirm("tok", "accept-both").key("tok").merged("api2").confirm("api2", "accept-both")
        .add("edge_suggested", verifier="api2", signer="tok").add("edge_confirmed", verifier="api2", signer="tok"),
     T0, [
         ("api2", "peer_keys", None, ()),
         ("tok", "mode", "sign-hybrid", ("verifier api2 peer keys not confirmed",)),
         ("api2", "mode", "hybrid-only", ("signer tok not at sign-hybrid",)),
         ("tok", "mode", "hybrid-only", ("tok not at sign-hybrid",)),
     ]),
    # A self-verifying signer is its own verifier: unprefixed own peer-key reasons, no "verifier tok ..." lines.
    ("self_verifying_signer_needs_own_peer_keys", fleet([svc("tok", ["signer"], self_verifies=True)]),
     L().merged("tok").confirm("tok", "accept-both").key("tok"), T0, [
         ("tok", "peer_keys", None, ()),
         ("tok", "mode", "sign-hybrid", ("peer keys not confirmed",)),
         ("tok", "mode", "hybrid-only", ("tok not at sign-hybrid",)),
     ]),
    ("self_verifying_signer_own_peer_keys_stale", fleet([svc("tok", ["signer"], self_verifies=True)]),
     L().merged("tok").confirm("tok", "accept-both", sha3=h({K1: M1})).key("tok", ml=M3), T0, [
         ("tok", "peer_keys", None, ()),
         ("tok", "mode", "sign-hybrid", ("peer keys stale",)),
         ("tok", "mode", "hybrid-only", ("tok not at sign-hybrid",)),
     ]),
    # A dual-role service verifying another signer needs that signer's key in its own deployed peer keys.
    ("dual_role_needs_trusted_signer_keys",
     fleet([svc("gw", ["signer", "verifier"], signer_ed25519_public_keys=(K2,)), svc("tok", ["signer"])],
           [("gw", "tok")]),
     L().merged("gw").confirm("gw", "accept-both").key("gw", ed=K2, ml=M2).merged("tok").confirm("tok", "accept-both"),
     T0, [
         ("gw", "mode", "sign-hybrid", ("signer tok key not collected", "peer keys not confirmed")),
         ("tok", "mode", "sign-hybrid", ("key not collected", "verifier gw peer keys not confirmed")),
         ("gw", "mode", "hybrid-only", ("gw not at sign-hybrid", "signer tok not at sign-hybrid")),
         ("tok", "mode", "hybrid-only", ("tok not at sign-hybrid",)),
     ]),
    ("hybrid_only_waits_signature_lifetime", A, ready().confirm("tok", "sign-hybrid", at=T0 + 100), T0 + 3699, [
        ("api", "mode", "hybrid-only", ("signature lifetime of tok not elapsed",)),
        ("tok", "mode", "hybrid-only", ()),
    ]),
    ("hybrid_only_after_signature_lifetime", A, ready().confirm("tok", "sign-hybrid", at=T0 + 100), T0 + 3700, [
        ("api", "mode", "hybrid-only", ()),
        ("tok", "mode", "hybrid-only", ()),
    ]),
    ("peer_key_reconfirm_does_not_restart_lifetime", fleet([svc("tok", ["signer"], self_verifies=True)]),
     L().merged("tok").key("tok").confirm("tok", "accept-both", sha3=h({K1: M1}))
        .confirm("tok", "sign-hybrid", at=T0 + 100).confirm("tok", "sign-hybrid", at=T0 + 3000, sha3=h({K1: M1})),
     T0 + 3700, [
         ("tok", "mode", "hybrid-only", ()),
     ]),
    ("verifier_with_no_signers_needs_only_accept_both", fleet([svc("api", ["verifier"])]),
     L().merged("api").confirm("api", "accept-both"), T0, [
         ("api", "mode", "hybrid-only", ()),
     ]),
]


@pytest.mark.parametrize("name,f,led,now,expected", CASES, ids=[c[0] for c in CASES])
def test_plan_table(name, f, led, now, expected):
    assert run(f, led, now) == expected


def test_modes_and_rank():
    assert MODES == ("classical", "accept-both", "sign-hybrid", "hybrid-only")
    assert [rank(m) for m in MODES] == [0, 1, 2, 3]


def test_action_allowed():
    assert Action("s", "code", None, ()).allowed
    assert not Action("s", "code", None, ("held: x",)).allowed


def test_held_verifier_blocks_its_signers_only():
    f = fleet([svc("tok", ["signer"]), svc("tok2", ["signer"]), svc("api", ["verifier"]), svc("web", ["verifier"])],
              [("api", "tok"), ("web", "tok2")])
    led = ready().merged("tok2").confirm("tok2", "accept-both").key("tok2").merged("web")
    led.confirm("web", "accept-both", sha3=h({K1: M1})).add("hold", service="api", reasons=["HOLD"])
    acts = {(a.service, a.target_mode): a.blocked_by for a in plan(f, state_from_ledger(led.entries, f), T0)}
    assert acts[("tok", "sign-hybrid")] == ("verifier api held",)
    assert acts[("tok2", "sign-hybrid")] == ()


def test_held_signer_blocks_only_itself():
    f = fleet([svc("tok", ["signer"]), svc("api", ["verifier"])], [("api", "tok")])
    led = ready().add("hold", service="tok", reasons=["HOLD"])
    acts = {(a.service, a.target_mode): a.blocked_by for a in plan(f, state_from_ledger(led.entries, f), T0)}
    assert acts[("tok", "sign-hybrid")] == ("held: HOLD",)
    assert acts[("api", "hybrid-only")] == ("signer tok not at sign-hybrid",)


def test_self_verifying_signer_waits_lifetime():
    f = fleet([svc("tok", ["signer"], self_verifies=True)])
    led = L().merged("tok").confirm("tok", "accept-both", sha3=h({K1: M1})).key("tok")
    led.confirm("tok", "sign-hybrid", at=T0 + 10)
    st = state_from_ledger(led.entries, f)
    assert ("tok", "tok") in st.edges
    assert rows(plan(f, st, T0 + 3609)) == [("tok", "mode", "hybrid-only", ("signature lifetime of tok not elapsed",))]
    assert rows(plan(f, st, T0 + 3610)) == [("tok", "mode", "hybrid-only", ())]


def test_out_of_order_confirmation_becomes_violation():
    # tok jumps to sign-hybrid while its verifier api is still classical without peer keys.
    led = L().merged("tok").merged("api").key("tok").confirm("tok", "sign-hybrid", ooo=True)
    st = state_from_ledger(led.entries, A)
    assert [e["service"] for e in st.out_of_order] == ["tok"]
    assert run(A, led) == [
        ("tok", "violation", "sign-hybrid", ("verifier api below accept-both while tok signs hybrid",)),
        ("tok", "violation", "sign-hybrid", ("verifier api peer keys not confirmed while tok signs hybrid",)),
        ("api", "mode", "accept-both", ()),
        ("api", "peer_keys", None, ()),
        ("api", "mode", "hybrid-only", ("api below accept-both", "signature lifetime of tok not elapsed",
                                        "violation at tok")),
        ("tok", "mode", "hybrid-only", ("violation at tok",)),
    ]
    # Confirming the missing prerequisites clears it: api at accept-both with peer keys deployed.
    led.confirm("api", "accept-both", sha3=h({K1: M1}))
    assert run(A, led) == [
        ("api", "mode", "hybrid-only", ("signature lifetime of tok not elapsed",)),
        ("tok", "mode", "hybrid-only", ()),
    ]


def test_violation_is_independent_of_the_flag():
    # Same state as above, but the confirmation was not flagged: the invariant still catches it.
    led = L().merged("tok").merged("api").key("tok").confirm("tok", "sign-hybrid")
    assert [r for r in run(A, led) if r[1] == "violation"] == [
        ("tok", "violation", "sign-hybrid", ("verifier api below accept-both while tok signs hybrid",)),
        ("tok", "violation", "sign-hybrid", ("verifier api peer keys not confirmed while tok signs hybrid",)),
    ]


def test_violation_blocks_dependants_and_downgrade_resolves():
    # api jumps to hybrid-only while tok is still at accept-both (I2).
    led = ready().confirm("api", "hybrid-only", ooo=True)
    assert run(A, led) == [
        ("api", "violation", "hybrid-only", ("signer tok not at sign-hybrid while api rejects classical",)),
        # tok's sign-hybrid is the fix for that violation, so it is not blocked by it
        ("tok", "mode", "sign-hybrid", ()),
    ] + READY_TAIL
    # Downgrading the offending service (itself recorded out of order) leaves nothing broken.
    led.confirm("api", "accept-both", ooo=True)
    assert run(A, led)[0] == ("tok", "mode", "sign-hybrid", ())


def test_signer_downgrade_under_hybrid_only_verifier_is_violation():
    led = ready().confirm("tok", "sign-hybrid").confirm("api", "hybrid-only", at=T0 + 4000)
    assert [r for r in run(A, led, T0 + 4500) if r[1] == "violation"] == []
    led.confirm("tok", "accept-both", at=T0 + 5000, ooo=True)
    assert run(A, led, T0 + 6000) == [
        ("api", "violation", "hybrid-only", ("signer tok not at sign-hybrid while api rejects classical",)),
        ("tok", "mode", "sign-hybrid", ()),
        ("tok", "mode", "hybrid-only", ("tok not at sign-hybrid",)),
    ]


def test_p1b_held_verifier_under_hybrid_signer_blocks_hybrid_only():
    led = ready().confirm("tok", "sign-hybrid", ooo=True).add("hold", service="api", reasons=["HOLD"], head="c1")
    assert run(A, led, T0 + 4000) == [
        ("tok", "violation", "sign-hybrid", ("verifier api held while tok signs hybrid",)),
        ("api", "mode", "hybrid-only", ("violation at tok", "held: HOLD")),
        ("tok", "mode", "hybrid-only", ("violation at tok",)),
    ]
    # The retry opens a code pull request: the hold clears and so does the violation.
    led.add("pr_opened", service="api", kind="code", url="u-retry", branch="aegis/api/pqc-staged")
    assert run(A, led, T0 + 4000) == [
        ("api", "mode", "hybrid-only", ()),
        ("tok", "mode", "hybrid-only", ()),
    ]


def test_p2_edge_confirmed_to_classical_verifier_after_sign_hybrid():
    f = fleet([svc("tok", ["signer"]), svc("api", ["verifier"]), svc("web", ["verifier"])], [("api", "tok")])
    led = ready().confirm("tok", "sign-hybrid").add("edge_confirmed", verifier="web", signer="tok")
    out = run(f, led, T0 + 4000)
    assert [r for r in out if r[1] == "violation"] == [
        ("tok", "violation", "sign-hybrid", ("verifier web below accept-both while tok signs hybrid",)),
        ("tok", "violation", "sign-hybrid", ("verifier web peer keys not confirmed while tok signs hybrid",)),
    ]
    assert ("api", "mode", "hybrid-only", ("violation at tok",)) in out


def test_p3_suggestion_naming_unknown_verifier_blocks_signer():
    f = fleet([svc("tok", ["signer"])])
    led = L().merged("tok").confirm("tok", "accept-both").key("tok")
    led.add("edge_suggested", verifier="ghost", signer="tok")
    assert state_from_ledger(led.entries, f).suggested_open == {("ghost", "tok")}
    assert run(f, led)[0] == ("tok", "mode", "sign-hybrid", ("open suggested edge ghost",))
    # Confirming does not make an unknown verifier safe; only a rejection resolves it.
    led.add("edge_confirmed", verifier="ghost", signer="tok")
    assert run(f, led)[0] == ("tok", "mode", "sign-hybrid", ("open suggested edge ghost",))
    led.add("edge_rejected", verifier="ghost", signer="tok")
    assert run(f, led)[0] == ("tok", "mode", "sign-hybrid", ())
    # Edges naming an unknown signer are dropped.
    assert state_from_ledger(L().add("edge_suggested", verifier="tok", signer="nobody").entries, f).suggested_open \
        == set()


def test_open_suggestion_while_signing_hybrid_is_violation():
    f = fleet([svc("tok", ["signer"]), svc("api", ["verifier"]), svc("web", ["verifier"])], [("api", "tok")])
    led = ready().confirm("tok", "sign-hybrid").add("edge_suggested", verifier="web", signer="tok")
    assert [r for r in run(f, led, T0 + 4000) if r[1] == "violation"] == [
        ("tok", "violation", "sign-hybrid", ("open suggested edge web while tok signs hybrid",))]
    led.add("edge_rejected", verifier="web", signer="tok")
    assert [r for r in run(f, led, T0 + 4000) if r[1] == "violation"] == []


def test_key_rotation_after_sign_hybrid_is_violation_until_reconfirmed():
    led = ready().confirm("tok", "sign-hybrid").key("tok", ml=M2)
    assert run(A, led, T0 + 4000) == [
        ("tok", "violation", "sign-hybrid", ("verifier api peer keys stale while tok signs hybrid",)),
        ("api", "peer_keys", None, ()),
        ("api", "mode", "hybrid-only", ("violation at tok",)),
        ("tok", "mode", "hybrid-only", ("violation at tok",)),
    ]
    led.confirm("api", "accept-both", sha3=h({K1: M2}))
    assert run(A, led, T0 + 4000) == [("api", "mode", "hybrid-only", ()), ("tok", "mode", "hybrid-only", ())]


def test_hybrid_only_confirmed_before_lifetime_is_violation():
    led = ready().confirm("tok", "sign-hybrid", at=T0 + 100).confirm("api", "hybrid-only", at=T0 + 200, ooo=True)
    assert run(A, led, T0 + 3699) == [
        ("api", "violation", "hybrid-only", ("api rejected classical before tok's signature lifetime elapsed",)),
        ("tok", "mode", "hybrid-only", ()),
    ]
    # Once tok's lifetime has passed since its sign-hybrid, the risk window is over and the violation clears.
    assert run(A, led, T0 + 3700) == [("tok", "mode", "hybrid-only", ())]
    # Re-entering hybrid-only after the lifetime also leaves nothing broken.
    led.confirm("api", "accept-both", at=T0 + 300).confirm("api", "hybrid-only", at=T0 + 3700)
    assert run(A, led, T0 + 3700) == [("tok", "mode", "hybrid-only", ())]


def test_self_verifying_signer_jumping_to_hybrid_only_is_violation():
    f = fleet([svc("tok", ["signer"], self_verifies=True)])
    led = L().merged("tok").key("tok").confirm("tok", "hybrid-only", sha3=h({K1: M1}), ooo=True)
    st = state_from_ledger(led.entries, f)
    assert st.signed_hybrid_at == {"tok": T0}
    assert run(f, led, T0 + 3599) == [
        ("tok", "violation", "hybrid-only", ("tok rejected classical before tok's signature lifetime elapsed",))]
    assert run(f, led, T0 + 3600) == []


def test_unknown_verifier_suggestion_while_signing_hybrid_is_violation():
    led = ready().confirm("tok", "sign-hybrid").add("edge_suggested", verifier="ghost", signer="tok")
    assert run(A, led, T0 + 4000) == [
        ("tok", "violation", "sign-hybrid", ("open suggested edge ghost while tok signs hybrid",)),
        ("api", "mode", "hybrid-only", ("violation at tok",)),
        ("tok", "mode", "hybrid-only", ("violation at tok",)),
    ]
    led.add("edge_rejected", verifier="ghost", signer="tok")
    assert run(A, led, T0 + 4000) == [("api", "mode", "hybrid-only", ()), ("tok", "mode", "hybrid-only", ())]


def test_order_deterministic():
    f = fleet([svc("tok", ["signer"], self_verifies=True), svc("tok2", ["signer"], external_verifiers="unknown"),
               svc("api", ["verifier"]), svc("gw", ["signer", "verifier"], signer_ed25519_public_keys=(K2,)),
               svc("go", ["verifier"], language="Go")],
              [("api", "tok"), ("gw", "tok"), ("api", "tok2"), ("go", "gw")])
    led = (L().merged("tok").confirm("tok", "accept-both").key("tok").merged("gw").key("gw", ed=K2, ml=M2)
           .add("edge_suggested", verifier="go", signer="tok2").add("hold", service="tok2", reasons=["x"]))
    entries = led.entries
    base = rows(plan(f, state_from_ledger(entries, f), T0))
    rnd = random.Random(7)
    for _ in range(20):
        svcs = list(f.services.values())
        trust = list(f.trust)
        ents = list(entries)
        rnd.shuffle(svcs), rnd.shuffle(trust), rnd.shuffle(ents)
        g = Fleet(version=1, name="f", defaults={}, services={s.id: s for s in svcs}, trust=tuple(trust), ledger={})
        assert rows(plan(g, state_from_ledger(ents, g), T0)) == base


def test_go_service_is_manual():
    f = fleet([svc("gov", ["verifier"], language="Go")])
    assert run(f, L()) == [
        ("gov", "mode", "accept-both", ()),
        ("gov", "mode", "hybrid-only", ("gov below accept-both",)),
    ]
    st = state_from_ledger(L().confirm("gov", "accept-both", manual=True).entries, f)
    assert st.manual == {"gov"} and st.modes["gov"] == ("accept-both", T0)


def test_peer_key_map_and_hash():
    f = fleet([svc("tok", ["signer"], self_verifies=True, signer_ed25519_public_keys=(K1, K2)),
               svc("api", ["verifier"])], [("api", "tok")])
    led = L().key("tok").key("tok", ed=K2, ml=M2).key("tok", ml=M3)
    st = state_from_ledger(led.entries, f)
    assert peer_key_map(f, st, "api") == {K1: M3, K2: M2}
    assert peer_key_map(f, st, "tok") == {K1: M3, K2: M2}
    assert peer_keys_sha3(f, st, "api") == h({K1: M3, K2: M2})


def test_signer_with_partial_keys_is_not_collected():
    f = fleet([svc("tok", ["signer"], signer_ed25519_public_keys=(K1, K2))])
    led = L().merged("tok").confirm("tok", "accept-both").key("tok")
    assert run(f, led)[0] == ("tok", "mode", "sign-hybrid", ("key not collected",))


def test_state_folding():
    f = fleet([svc("tok", ["signer"], self_verifies=True), svc("api", ["verifier"]), svc("web", ["verifier"])],
              [("api", "tok")])
    led = (L().add("edge_suggested", verifier="web", signer="tok").add("edge_confirmed", verifier="web", signer="tok")
           .add("edge_rejected", verifier="web", signer="tok").add("edge_suggested", verifier="api", signer="tok")
           .add("override", signer="tok", what="external-verifiers", reason="r")
           .add("hold", service="api", reasons=["a", "b"], head="c1")
           .confirm("tok", "accept-both", at=T0 + 1).confirm("tok", "accept-both", at=T0 + 2, sha3="ab" * 32))
    st = state_from_ledger(led.entries, f)
    assert st.edges == {("api", "tok"), ("tok", "tok")}
    assert st.rejected == {("web", "tok")}
    assert st.suggested_open == set()
    assert st.overrides == {"tok": "r"}
    assert st.holds == {"api": {"reasons": ["a", "b"], "head": "c1"}}
    assert st.modes == {"tok": ("accept-both", T0 + 1)}
    assert st.peer_keys_confirmed == {"tok": "ab" * 32}
    assert st.out_of_order == [] and st.manual == set()


def test_held_verifier_code_retry_allowed_and_signers_blocked():
    led = L().merged("tok").confirm("tok", "accept-both").key("tok").add("hold", service="api", reasons=["HOLD"],
                                                                        head="c1")
    st = state_from_ledger(led.entries, A)
    assert st.holds == {"api": {"reasons": ["HOLD"], "head": "c1"}}
    acts = {(a.service, a.kind, a.target_mode): a.blocked_by for a in plan(A, st, T0)}
    assert acts[("api", "code", None)] == ()
    assert acts[("api", "mode", "accept-both")] == ("code pull request not merged", "held: HOLD")
    assert "verifier api held" in acts[("tok", "mode", "sign-hybrid")]


def test_code_pr_after_hold_clears_it():
    led = L().add("hold", service="api", reasons=["HOLD"], head="c1")
    led.add("pr_opened", service="api", kind="code", url="u2", branch="aegis/api/pqc-staged")
    st = state_from_ledger(led.entries, A)
    assert st.holds == {} and st.code_pr == {"api": "open"}
    # a non-code pull request does not clear a hold
    led2 = L().add("hold", service="api", reasons=["HOLD"], head="c1")
    led2.add("pr_opened", service="api", kind="peer_keys", url="u3", branch="aegis/api/pqc-peer-keys")
    assert "api" in state_from_ledger(led2.entries, A).holds


# ---------------------------------------------------------------- manifest graph binding (final review, Important 5)
G0 = fleet([svc("tok", ["signer"], external_verifiers="unknown", self_verifies=True), svc("api", ["verifier"]),
            svc("api2", ["verifier"]), svc("x", ["verifier"])], [("api", "tok"), ("api2", "tok")])


def _edited(edit):
    tok = G0.services["tok"]
    if edit == "edge deleted":
        return dataclasses.replace(G0, trust=G0.trust[:1])
    change = {"external_verifiers none": {"external_verifiers": "none"}, "self_verifies false": {"self_verifies": False},
              "shorter lifetime": {"max_signature_lifetime_s": 60}}[edit]
    return dataclasses.replace(G0, services={**G0.services, "tok": dataclasses.replace(tok, **change)})


def _graph_ledger():
    return (L().add("genesis", graph_sha3=graph_sha3(G0)).merged("tok").merged("api").merged("api2")
            .confirm("api", "accept-both").confirm("api2", "accept-both").key("tok"))


@pytest.mark.parametrize("edit", ["edge deleted", "external_verifiers none", "self_verifies false",
                                  "shorter lifetime"])
def test_manifest_graph_edit_blocks_mode_and_peer_keys_until_operator_ack(edit):
    led = _graph_ledger()
    assert all(GRAPH_CHANGED not in a.blocked_by for a in plan(G0, state_from_ledger(led.entries, G0), T0))
    g = _edited(edit)
    assert graph_sha3(g) != graph_sha3(G0)
    acts = plan(g, state_from_ledger(led.entries, g), T0)
    gated = [a for a in acts if a.kind in ("mode", "peer_keys")]
    assert gated and {a.kind for a in gated} == {"mode", "peer_keys"}
    assert all(a.blocked_by[-1] == GRAPH_CHANGED for a in gated)
    assert [a for a in acts if a.kind == "code"] == [Action("x", "code", None, ())]  # code actions unaffected
    # a writer-kind entry carrying graph_sha3 is not an acknowledgement (that would be the MCP path)
    led.add("hold", service="x", reasons=["r"], head="h", graph_sha3=graph_sha3(g))
    assert all(GRAPH_CHANGED in a.blocked_by for a in plan(g, state_from_ledger(led.entries, g), T0)
               if a.kind in ("mode", "peer_keys"))
    led.add("graph_ack", graph_sha3=graph_sha3(g))
    assert all(GRAPH_CHANGED not in a.blocked_by for a in plan(g, state_from_ledger(led.entries, g), T0))


def test_graph_sha3_ignores_order_and_config_locations():
    swapped = dataclasses.replace(G0, trust=tuple(reversed(G0.trust)),
                                  services=dict(reversed(list(G0.services.items()))))
    cfg = dataclasses.replace(G0, services={**G0.services, "api": dataclasses.replace(
        G0.services["api"], mode_config={"file": "a.yaml", "key": "k"})})
    assert graph_sha3(swapped) == graph_sha3(cfg) == graph_sha3(G0)


# ---------------------------------------------------------------- open config PRs now blocked (final review, Important 4)
def test_open_mode_and_peer_key_prs_listed_when_their_step_is_blocked():
    from aegis.fleet.report import blocked_pr_line, blocked_prs
    led = ready().add("pr_opened", service="tok", kind="mode", url="u-sh", branch="b1", mode="sign-hybrid")
    led.add("pr_opened", service="api", kind="mode", url="u-ab", branch="b2", mode="accept-both")  # api is there
    st = state_from_ledger(led.entries, A)
    assert set(st.config_prs) == {"u-sh", "u-ab"}
    assert blocked_prs(st, plan(A, st, T0)) == []  # sign-hybrid allowed; api accept-both has no action any more
    led.confirm("api", "classical")  # a downgrade: tok's sign-hybrid is blocked again
    st = state_from_ledger(led.entries, A)
    (p,) = blocked_prs(st, plan(A, st, T0))
    assert p["url"] == "u-sh" and p["kind"] == "mode" and "verifier api below accept-both" in p["blocked_by"]
    assert blocked_pr_line(p).startswith("open PR u-sh for tok sign-hybrid — now blocked: verifier api below")
    led.add("pr_closed", url="u-sh")
    st = state_from_ledger(led.entries, A)
    assert "u-sh" not in st.config_prs and blocked_prs(st, plan(A, st, T0)) == []
    # a peer-key PR is blocked once the manifest graph changes under it
    led2 = _graph_ledger().add("pr_opened", service="api", kind="peer_keys", url="u-pk", branch="b3")
    g = _edited("shorter lifetime")
    st = state_from_ledger(led2.entries, g)
    (p,) = blocked_prs(st, plan(g, st, T0))
    assert p["url"] == "u-pk" and p["mode"] is None and p["blocked_by"] == [GRAPH_CHANGED]
    assert " for api peer keys — now blocked: manifest graph changed" in blocked_pr_line(p)


def test_only_genesis_trust_update_and_graph_ack_acknowledge_a_graph():
    g = _edited("edge deleted")
    led = _graph_ledger()
    for kind, data in (("mode_confirmed", dict(service="x", mode="accept-both", manual=False, peer_keys_sha3=None,
                                                out_of_order=False)),
                       ("override", dict(signer="tok", what="external-verifiers", reason="r")),
                       ("edge_confirmed", dict(verifier="api", signer="tok")),
                       ("key_collected", dict(signer="tok", ed25519=K1, ml_dsa=M2))):
        led.add(kind, graph_sha3=graph_sha3(g), **data)  # recorded for audit, not an acknowledgement
        st = state_from_ledger(led.entries, g)
        assert st.graph_sha3 == graph_sha3(G0)
        assert any(GRAPH_CHANGED in a.blocked_by for a in plan(g, st, T0)), kind
    led.add("trust_update", graph_sha3=graph_sha3(g))
    assert all(GRAPH_CHANGED not in a.blocked_by for a in plan(g, state_from_ledger(led.entries, g), T0))
