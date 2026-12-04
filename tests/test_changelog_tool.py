import importlib.util
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("changelog_tool", os.path.join(ROOT, "tools", "changelog.py"))
cl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cl)

LOG = """# Changelog

Intro.

## [Unreleased]

### Fixed
- Old fix.

## [1.0.0] - 2026-01-01

### Added
- First.
"""


def _repo(tmp_path, frags):
    (tmp_path / "tools").mkdir()
    (tmp_path / "changes").mkdir()
    (tmp_path / "CHANGELOG.md").write_text(LOG)
    (tmp_path / "changes" / "README.md").write_text("ignored")
    for name, text in frags.items():
        (tmp_path / "changes" / name).write_text(text)
    return tmp_path


def test_repo_fragments_are_valid():
    cl.fragments(os.path.join(ROOT, "changes"))


def test_release_merges_unreleased_and_fragments(tmp_path, monkeypatch):
    r = _repo(tmp_path, {"b-thing.added.md": "- B added.\n", "a-thing.added.md": "- A added.\n  More.\n",
                         "fix-x.fixed.md": "- New fix.\n"})
    monkeypatch.setattr(cl, "ROOT", str(r))
    assert cl.main(["release", "1.1.0", "2026-12-04"]) == 0
    out = (r / "CHANGELOG.md").read_text()
    assert out.startswith("# Changelog\n\nIntro.\n\n## [Unreleased]\n\n## [1.1.0] - 2026-12-04\n\n")
    rel = out.split("## [1.1.0] - 2026-12-04\n\n", 1)[1].split("## [1.0.0]", 1)[0]
    assert rel == "### Added\n- A added.\n  More.\n- B added.\n\n### Fixed\n- Old fix.\n- New fix.\n\n"
    assert "### Added\n- First." in out
    assert sorted(os.listdir(r / "changes")) == ["README.md"]


@pytest.mark.parametrize("name,text", [("Bad_Name.added.md", "- x"), ("x.feature.md", "- x"),
                                       ("x.added.md", "no bullet"), ("x.added.md", "- x\n### Added\n- y")])
def test_malformed_fragment_is_rejected(tmp_path, monkeypatch, name, text):
    r = _repo(tmp_path, {name: text})
    monkeypatch.setattr(cl, "ROOT", str(r))
    assert cl.main(["check"]) == 1
    assert cl.main(["release", "1.1.0"]) == 1
    assert (r / "CHANGELOG.md").read_text() == LOG
