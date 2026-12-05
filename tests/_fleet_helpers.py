"""Shared fleet test helpers (a shared conftest fixture is not allowed)."""
import pytest
from aegis import signing
from aegis.fleet import ledger as L
from aegis.fleet import operator_key as ok
from aegis.fleet.manifest import Fleet

PASS = "correct horse battery"
ACTOR = "tester/cli"


def ledger_fleet(writers, operators, services=None, trust=(), name="f"):
    return Fleet(version=1, name=name, defaults={}, services=services or {}, trust=tuple(trust),
                 ledger={"writers": list(writers), "operators": list(operators)})


def make_env(tmp_path, monkeypatch, services=None, trust=()):
    """Temp AEGIS_HOME with writer and operator keys, the prompt seam answering PASS, and an initialised ledger."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("AEGIS_HOME", str(home))
    writer_fp = signing.keygen()
    monkeypatch.setattr(ok, "_prompt", lambda label: PASS)
    op_fp = ok.keygen()
    fleet_dir = tmp_path / "fleet"
    fleet_dir.mkdir()
    fleet = ledger_fleet([writer_fp], [op_fp], services, trust)
    L.init_genesis(str(fleet_dir), fleet, ACTOR)
    return fleet, L.Ledger(str(fleet_dir), fleet)
