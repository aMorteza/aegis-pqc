import pytest
from pqcrypto.kem import ml_kem_768
from pqcrypto.sign import ml_dsa_65

from pqc_netgate import crypto_modes as cm
from pqc_netgate.frame import FRAME_SIZE, HEADER_SIZE, Frame, expected_state_chain, make_frame


@pytest.fixture(scope="module")
def ids():
    return cm.HybridIdentity.generate(), cm.HybridIdentity.generate()


def frame(i=7):
    return make_frame(i, expected_state_chain(i + 1)[i], 123456789)


def test_frame_is_64_bytes_and_roundtrips():
    f = frame()
    assert len(f.pack()) == FRAME_SIZE == 64
    assert Frame.unpack(f.pack()) == f


def test_primitive_sizes():
    assert ml_dsa_65.SIGNATURE_SIZE == 3309
    assert cm.HYBRID_SIG == 3373
    pk, _ = ml_kem_768.keygen()
    ct, ss = ml_kem_768.encaps(pk)  # tuple order: (ciphertext, shared_secret)
    assert (len(ct), len(ss)) == (1088, 32) == (ml_kem_768.CIPHERTEXT_SIZE, ml_kem_768.SHARED_SECRET_SIZE)


def _modes(ids):
    c, _ = ids
    key = bytes(range(32))
    return [
        (cm.ClassicalEd25519(sk=c.ed_sk), cm.ClassicalEd25519(pk=c.ed_pk), 64),
        (cm.NaiveHybridMLDSA65(c), cm.NaiveHybridMLDSA65(cm.HybridIdentity.from_public(c.public_bytes())), 3373),
        (cm.KemBootstrapMAC(key), cm.KemBootstrapMAC(key), 16),
    ]


@pytest.mark.parametrize("idx", [0, 1, 2])
def test_seal_open_sizes_roundtrip(ids, idx):
    tx, rx, tag = _modes(ids)[idx]
    dg = tx.seal(frame())
    assert len(dg) == HEADER_SIZE + FRAME_SIZE + tag == tx.datagram_size()
    assert rx.open(dg) == frame()


@pytest.mark.parametrize("idx", [0, 1, 2])
@pytest.mark.parametrize("pos", [5, 20, -1])
def test_tamper_rejected(ids, idx, pos):
    tx, rx, _ = _modes(ids)[idx]
    dg = bytearray(tx.seal(frame()))
    dg[pos] ^= 0x01
    with pytest.raises(cm.AuthError):
        rx.open(bytes(dg))


def test_wrong_key_rejected(ids):
    c, s = ids
    with pytest.raises(cm.AuthError):
        cm.NaiveHybridMLDSA65(s).open(cm.NaiveHybridMLDSA65(c).seal(frame()))
    with pytest.raises(cm.AuthError):
        cm.KemBootstrapMAC(bytes(32)).open(cm.KemBootstrapMAC(bytes([1]) * 32).seal(frame()))


def test_replay_and_reorder_rejected():
    k = bytes(range(32))
    tx, rx = cm.KemBootstrapMAC(k), cm.KemBootstrapMAC(k)
    d5, d6 = tx.seal(frame(5)), tx.seal(frame(6))
    rx.open(d5)
    with pytest.raises(cm.ReplayError):
        rx.open(d5)  # exact replay
    rx.open(d6)
    with pytest.raises(cm.ReplayError):
        rx.open(d5)  # late/reordered
    assert rx.replays_rejected == 2


def test_handshake_derives_same_key(ids):
    c, s = ids
    c_pub, s_pub = (cm.HybridIdentity.from_public(x.public_bytes()) for x in ids)
    hello, st = cm.client_hello(c)
    assert len(hello) == cm.CH_LEN == 32 + 1184 + 3373
    resp, k_srv = cm.server_respond(hello, c_pub, s)
    assert len(resp) == cm.SH_LEN == 32 + 1088 + 3373
    k_cli = cm.client_finish(st, resp, s_pub)
    assert k_cli == k_srv and len(k_cli) == 32
    # fresh ephemeral keys -> fresh session key
    hello2, st2 = cm.client_hello(c)
    resp2, k2 = cm.server_respond(hello2, c_pub, s)
    assert k2 != k_cli


def test_handshake_rejects_wrong_identity_and_tamper(ids):
    c, s = ids
    impostor = cm.HybridIdentity.generate()
    c_pub = cm.HybridIdentity.from_public(c.public_bytes())
    hello, st = cm.client_hello(impostor)
    with pytest.raises(cm.AuthError):
        cm.server_respond(hello, c_pub, s)
    hello, st = cm.client_hello(c)
    resp, _ = cm.server_respond(hello, c_pub, s)
    bad = bytearray(resp); bad[40] ^= 1  # flip a KEM ciphertext bit
    with pytest.raises(cm.AuthError):
        cm.client_finish(st, bytes(bad), cm.HybridIdentity.from_public(s.public_bytes()))


def test_identity_file_roundtrip(tmp_path, ids):
    c, _ = ids
    cm.save_identity(c, tmp_path / "c.key", tmp_path / "c.pub")
    assert oct((tmp_path / "c.key").stat().st_mode & 0o777) == "0o600"
    loaded = cm.load_identity(tmp_path / "c.key")
    pub = cm.load_public(tmp_path / "c.pub")
    sig = loaded.sign(b"m")
    pub.verify(b"m", sig)
    c.verify(b"m", sig)
