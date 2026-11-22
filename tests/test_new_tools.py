"""新規追加ツール（`check_toolchain.py` / `make_exercise.py`）と拡張機能（`check_readme` / `lessons`）の単体テスト。"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import check_readme
import check_toolchain
import lessons
import make_exercise

ROOT = Path(__file__).resolve().parent.parent


def test_check_toolchain_detects_ok_and_drift() -> None:
    """`check_toolchain.check_drift` が基準一致で空、不一致で項目を返すこと（T415）。"""
    ok_vers = {"gcc": "15.2.0", "glibc": "2.43", "qemu": "10.2.1", "pwntools": "4.15.0"}
    assert check_toolchain.check_drift(ok_vers) == []

    bad_vers = {"gcc": "14.1.0", "glibc": "2.39", "qemu": "10.2.1", "pwntools": "4.15.0"}
    drifts = check_toolchain.check_drift(bad_vers)
    assert len(drifts) == 2
    assert any("gcc:" in d for d in drifts)
    assert any("glibc:" in d for d in drifts)


def test_make_exercise_replaces_payload_and_runs_cli(tmp_path: Path) -> None:
    """`make_exercise.py` がペイロード代入を `TODO(exercise)` に置換して出力できること（T152）。"""
    out_file = tmp_path / "lv11_ex.py"
    rc = make_exercise.main(["--arch", "aarch64", "--level", "11", "--output", str(out_file)])
    assert rc == 0
    text = out_file.read_text(encoding="utf-8")
    assert "EXERCISE SKELETON (aarch64 Lv11)" in text
    assert "TODO(exercise): `chain` を組み立てる" in text
    assert 'chain = b""' in text


def test_check_readme_supports_explicit_anchors_and_url_syntax() -> None:
    """`check_readme.py` が `<a id="...">` と外部 URL 構文を検証できること（T268 / T383）。"""
    sample = '## 見出し\n<a id="custom-anchor"></a>\n```sh\n<a id="ignored-in-fence"></a>\n```\n'
    anchors = check_readme.explicit_anchors_of(sample)
    assert anchors == {"custom-anchor"}

    assert check_readme.check_external_urls("[ok](https://example.com/a)") == []
    bad = check_readme.check_external_urls("[bad](https://invalid_host_no_dot/a)")
    assert len(bad) == 1


def test_lessons_allow_gaps_filters_intentionally_declared_gaps(monkeypatch) -> None:
    """`lessons.ALLOW_GAPS` に登録された `(講義, arch)` は既定の `gaps()` から除外されること（T403）。"""
    fake_lessons = [*lessons.LESSONS, ("実験講義", {"aarch64": "Lv23", "x64": None, "armhf": None})]
    monkeypatch.setattr(lessons, "LESSONS", fake_lessons)
    assert len(lessons.gaps()) == 2
    monkeypatch.setattr(lessons, "ALLOW_GAPS", {("実験講義", "x64"), ("実験講義", "armhf")})
    assert lessons.gaps() == []
    assert len(lessons.gaps(include_allowed=True)) == 2


def test_pytest_tmp_path_uses_repo_tmp(tmp_path: Path) -> None:
    """pytest の一時複製が tmpfs (/tmp) や /var ではなく repo/.tmp 配下に作られること。"""
    repo_tmp = (ROOT / ".tmp").resolve()
    resolved_tmp = tmp_path.resolve()
    assert Path("/tmp") not in resolved_tmp.parents
    assert Path("/var") not in resolved_tmp.parents
    if Path(os.environ.get("TMPDIR", str(repo_tmp))).resolve() == repo_tmp:
        assert repo_tmp in resolved_tmp.parents

    temp_dir = Path(tempfile.gettempdir()).resolve()
    assert Path("/tmp") not in temp_dir.parents
    assert Path("/var") not in temp_dir.parents


def test_large_workdirs_use_repo_tmp_not_tmp_or_var() -> None:
    """大きい一時領域（clone_check・Makefile PYTEST_TMPDIR・conftest）が repo/.tmp を使うこと。"""
    clone_check = (ROOT / "tools/clone_check.sh").read_text(encoding="utf-8")
    assert 'BASE_TMP="$REPO_ROOT/.tmp"' in clone_check
    assert "/tmp/clone-check" not in clone_check
    assert "/var/tmp/clone-check" not in clone_check

    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    assert "$(CURDIR)/.tmp" in makefile
    assert "/var/tmp" not in makefile

    conftest = (ROOT / "tests/conftest.py").read_text(encoding="utf-8")
    assert 'ROOT / ".tmp"' in conftest
    assert "/var/tmp" not in conftest
