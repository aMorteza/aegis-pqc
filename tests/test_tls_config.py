"""aegis tls-config: hybrid ML-KEM group first in TLS server configuration."""
import json

import pytest

from aegis.cli import main
from aegis.scanner import scan_path
from aegis.tls_config import HYBRID, plan_groups, remediate_paths, remediate_text


@pytest.mark.parametrize("path,before,after", [
    ("nginx.conf", "    ssl_ecdh_curve X25519:prime256v1;  # pinned\n",
     "    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;  # pinned\n"),
    ("nginx.conf", "ssl_conf_command Groups X25519;\n", "ssl_conf_command Groups X25519MLKEM768:X25519;\n"),
    ("httpd.conf", 'SSLOpenSSLConfCmd Curves "X25519:secp384r1"\n',
     'SSLOpenSSLConfCmd Curves "X25519MLKEM768:X25519:secp384r1"\n'),
    ("haproxy.cfg", "  ssl-default-bind-curves X25519:P-256\n", "  ssl-default-bind-curves X25519MLKEM768:X25519:P-256\n"),
    ("haproxy.cfg", "  bind :443 ssl crt /x.pem curves X25519 alpn h2\n",
     "  bind :443 ssl crt /x.pem curves X25519MLKEM768:X25519 alpn h2\n"),
    ("envoy.yaml", '  ecdh_curves: ["X25519", "P-256"]\n', '  ecdh_curves: ["X25519MLKEM768", "X25519", "P-256"]\n'),
    ("envoy.yaml", "  ecdh_curves:\n  - X25519\n  - P-256\n", "  ecdh_curves:\n  - X25519MLKEM768\n  - X25519\n  - P-256\n"),
    ("ingress.yaml", "data:\n  ssl-ecdh-curve: 'X25519:secp384r1'\n", "data:\n  ssl-ecdh-curve: 'X25519MLKEM768:X25519:secp384r1'\n"),
])
def test_hybrid_group_goes_first_and_rerun_is_a_no_op(path, before, after):
    new, findings = remediate_text(before, path)
    assert new == after
    assert [f["action"] for f in findings] == ["rewrite"]
    assert remediate_text(new, path) == (new, [])


@pytest.mark.parametrize("value", ["auto", "X25519MLKEM768:X25519", "x25519mlkem768", "SecP256r1MLKEM768:P-256"])
def test_auto_and_lists_that_already_offer_ml_kem_are_left_alone(value):
    text = f"ssl_ecdh_curve {value};\n"
    assert remediate_text(text, "nginx.conf") == (text, [])


def test_nist_only_lists_get_an_advisory_not_an_x25519_edit():
    text = "SSLOpenSSLConfCmd Groups secp384r1:prime256v1\nssl_ecdh_curve prime256v1;\n"
    new, findings = remediate_text(text, "site.conf")
    assert new == text
    assert [(f["line"], f["action"]) for f in findings] == [(1, "advise"), (2, "advise")]
    assert "SecP384r1MLKEM1024" in findings[0]["note"] and "SecP256r1MLKEM768" in findings[1]["note"]
    assert plan_groups(["X448"]) == ("rewrite", HYBRID)


@pytest.mark.parametrize("path,line", [
    ("nginx.conf", "ssl_protocols TLSv1.2;"),
    ("httpd.conf", "SSLProtocol all -TLSv1.3"),
    ("httpd.conf", "SSLProtocol TLSv1.2"),
    ("haproxy.cfg", "  ssl-default-bind-options ssl-min-ver TLSv1.2 no-tlsv13"),
    ("haproxy.cfg", "  bind :443 ssl crt /x.pem ssl-max-ver TLSv1.2"),
    ("envoy.yaml", "  tls_maximum_protocol_version: TLSv1_2"),
])
def test_tls13_disabled_is_reported_not_rewritten(path, line):
    new, findings = remediate_text(line + "\n", path)
    assert new == line + "\n"
    assert [f["action"] for f in findings] == ["advise"] and "TLS 1.3" in findings[0]["note"]


@pytest.mark.parametrize("path,line", [("nginx.conf", "ssl_protocols TLSv1.2 TLSv1.3;"),
                                       ("httpd.conf", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1"),
                                       ("envoy.yaml", "  tls_maximum_protocol_version: TLSv1_3")])
def test_tls13_enabled_is_quiet(path, line):
    assert remediate_text(line + "\n", path)[1] == []


def test_comments_crlf_and_other_lines_are_preserved():
    text = "# ssl_ecdh_curve X25519;\r\nserver {\r\n\tssl_ecdh_curve X25519 ; # keep\r\n}\r\n"
    new, _ = remediate_text(text, "nginx.conf")
    assert new == "# ssl_ecdh_curve X25519;\r\nserver {\r\n\tssl_ecdh_curve X25519MLKEM768:X25519 ; # keep\r\n}\r\n"


def test_yaml_keys_only_in_yaml_and_conf_keys_only_outside_it():
    assert remediate_text("ssl-ecdh-curve: X25519\n", "x.conf")[1] == []
    assert remediate_text("ssl_ecdh_curve X25519;\n", "x.yaml")[1] == []


def _rules(tmp_path, rel):
    inv = scan_path(str(tmp_path))
    return {(f["line"], f["rule"]) for f in inv["findings"] if f["file"].endswith(rel)}


@pytest.mark.parametrize("rel,text", [
    ("nginx.conf", "server {\n  ssl_ecdh_curve X25519:prime256v1;\n  listen 443;\n}\n"),
    ("envoy.yaml", "tls_params:\n  ecdh_curves: [X25519, P-256]\n"),
    ("envoy-block.yaml", "tls_params:\n  ecdh_curves:\n  - X25519\n  - P-256\n"),
    ("haproxy.cfg", "global\n  ssl-default-bind-curves X25519:P-256\n"),
])
def test_rescan_after_remediation_no_longer_reports_classical_key_exchange(tmp_path, rel, text):
    (tmp_path / rel).write_text(text)
    assert any(rule == "ECDH_X25519" for _, rule in _rules(tmp_path, rel))
    remediate_paths([str(tmp_path)], write=True)
    assert HYBRID in (tmp_path / rel).read_text()
    assert not any(rule == "ECDH_X25519" for _, rule in _rules(tmp_path, rel))


def test_cli_dry_run_exits_1_and_write_applies(tmp_path, capsys):
    conf = tmp_path / "nginx.conf"
    conf.write_text("ssl_ecdh_curve X25519;\nssl_ecdh_curve secp384r1;\n")
    assert main(["tls-config", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "+ssl_ecdh_curve X25519MLKEM768:X25519;" in out and "advisory" in out and "OpenSSL 3.5" in out
    assert conf.read_text() == "ssl_ecdh_curve X25519;\nssl_ecdh_curve secp384r1;\n"
    assert main(["tls-config", str(conf), "--write", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["written"] and doc["files"][0]["findings"][0]["action"] == "rewrite"
    assert conf.read_text() == "ssl_ecdh_curve X25519MLKEM768:X25519;\nssl_ecdh_curve secp384r1;\n"
    assert main(["tls-config", str(conf)]) == 0


def test_cli_without_paths_prints_usage():
    assert main(["tls-config"]) == 2
