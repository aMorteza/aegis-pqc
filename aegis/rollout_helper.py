"""Aegis-side access to the vendored rollout helper (aegis/data/aegis_pqc_rollout.py)."""
import hashlib
from pathlib import Path

FILENAME = "aegis_pqc_rollout.py"
_SOURCE_PATH = Path(__file__).resolve().parent / "data" / FILENAME


def source() -> str:
    """The helper source, exactly as shipped."""
    return _SOURCE_PATH.read_bytes().decode("utf-8")


SHA3 = hashlib.sha3_256(source().encode()).hexdigest()


def install(tree: str, rel_dir: str) -> str:
    """Write the helper under tree/rel_dir; return its tree-relative path (posix separators)."""
    d = Path(rel_dir)
    if d.is_absolute() or ".." in d.parts:
        raise ValueError("rel_dir must be relative and contain no '..': %r" % (rel_dir,))
    root = Path(tree).resolve()
    dest = (root / d / FILENAME).resolve()
    if root not in dest.parents:
        raise ValueError("rel_dir escapes the tree: %r" % (rel_dir,))
    rel = dest.relative_to(root).as_posix()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(source().encode())
    return rel


def intact(tree: str, rel_path: str) -> bool:
    """True if the installed file still matches the shipped source byte for byte."""
    try:
        data = (Path(tree) / rel_path).read_bytes()
    except OSError:
        return False
    return hashlib.sha3_256(data).hexdigest() == SHA3
