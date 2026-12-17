import json

from pqc_netgate import caps


def test_caps_follow_profile_mtu(capsys):
    assert caps.main(["--profile", "iot_lpwan"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out == {"cookie": 4096, "header": 8192, "token": 8192, "datagram": 512 - 28}
    caps.main(["--profile", "satcom_geo", "--ipv6"])
    assert json.loads(capsys.readouterr().out)["datagram"] == 1280 - 48


def test_every_profile_is_tighter_than_the_aegis_default():
    links = json.loads(caps.PROFILES.read_text())
    for name, prof in links.get("profiles", links).items():
        c = caps.transport_caps(prof)
        assert all(type(v) is int and v > 0 for v in c.values())
        assert c["datagram"] < 1472, name          # 1472 = Aegis default (MTU 1500)
        assert c["datagram"] < 3373 + 68           # a per-packet hybrid signature frame never fits
