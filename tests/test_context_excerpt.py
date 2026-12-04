"""Large target files are sent as excerpts with real line numbers instead of HOLDing (aegis/remediate/context.py)."""
import pytest

from aegis.remediate import context as ctx
from aegis.remediate.workitems import plan_work_items
from aegis.scanner import scan_path

FILLER = "".join(f"\ndef helper_{i}(x):\n    '''{'pad ' * 40}'''\n    return x + {i}\n" for i in range(400))


def _item(root):
    (w,) = plan_work_items(scan_path(str(root)))
    return w


def test_large_python_file_becomes_an_excerpt(tmp_path):
    src = ("import os\nfrom cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
           + FILLER + "\n\nclass Signer:\n    def __init__(self):\n        self._k = Ed25519PrivateKey.generate()\n\n"
           "    def sign(self, m):\n        return self._k.sign(m)\n" + FILLER.replace("helper_", "tail_"))
    (tmp_path / "svc.py").write_text(src)
    assert len(src) > ctx.MAX_FILE_CHARS
    w = _item(tmp_path)
    files = {f.path: f.content for f in ctx.build_context(str(tmp_path), w)}
    ex = files["svc.py"]
    lines = src.splitlines()
    cls_line = next(i for i, ln in enumerate(lines, 1) if ln.startswith("class Signer"))
    assert ex.startswith("[Aegis excerpt of a large file") and len(ex) < ctx.MAX_FILE_CHARS
    assert f"{cls_line:>{len(str(len(lines)))}} | class Signer:" in ex            # real line numbers
    assert "class Signer header" in ex and "FunctionDef __init__" in ex and "imports" in ex and "Ed25519PrivateKey.generate()" in ex
    assert "helper_5(" not in ex and "tail_5(" not in ex                      # unrelated code is not sent


def test_large_go_file_window_and_import_block(tmp_path):
    body = "".join(f"func f{i}() int {{ return {i} }} // {'pad ' * 30}\n" for i in range(600))
    src = ('package svc\n\nimport (\n\t"crypto/ed25519"\n)\n\n' + body
           + "func Sign(k ed25519.PrivateKey, m []byte) []byte {\n\treturn ed25519.Sign(k, m)\n}\n" + body)
    (tmp_path / "svc.go").write_text(src)
    w = _item(tmp_path)
    ex = {f.path: f.content for f in ctx.build_context(str(tmp_path), w)}["svc.go"]
    assert "imports" in ex and "crypto/ed25519" in ex and "return ed25519.Sign(k, m)" in ex
    assert "f300()" not in ex and len(ex) < ctx.MAX_FILE_CHARS


def test_no_anchor_or_oversized_excerpt_still_holds(tmp_path):
    (tmp_path / "svc.py").write_text("from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
                                     "K = Ed25519PrivateKey\n")
    w = _item(tmp_path)
    with pytest.raises(ctx.ContextTooLarge):
        ctx.excerpt("svc.py", "x = 1\n" * 10, w)                              # no finding line located
    huge = "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n" + "\n".join(
        f"K{i} = Ed25519PrivateKey.generate()  # {'pad ' * 20}" for i in range(2000))
    with pytest.raises(ctx.ContextTooLarge):
        ctx.excerpt("svc.py", huge, w)                                        # the excerpt itself is too big


def test_small_files_are_sent_whole(tmp_path):
    src = "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\nK = Ed25519PrivateKey.generate()\n"
    (tmp_path / "svc.py").write_text(src)
    w = _item(tmp_path)
    assert {f.path: f.content for f in ctx.build_context(str(tmp_path), w)}["svc.py"] == src
