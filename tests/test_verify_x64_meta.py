"""x64 `verify_x64.sh` のメタテスト（T50 / T51 / T55）。"""

from __future__ import annotations

import json
import re
from pathlib import Path

from verify_meta_helpers import (
    FAIL_STUB,
    PARSE_LEVEL,
    copy_repo,
    markers_of,
    run_verify,
    stub_script,
)


def test_x64_verify_fails_when_stage_exits_nonzero(tmp_path: Path) -> None:
    """段階失敗時に `verify_x64.sh` が非 0 で終わること。"""
    work = copy_repo(tmp_path)
    stub_script(work / "exploit_x64.py", FAIL_STUB)
    r = run_verify("./verify_x64.sh", work, "--quick")
    assert r.returncode != 0, f"失敗した段階があるのに exit 0:\n{r.stdout[-2000:]}"
    assert "FAIL あり" in r.stdout
    assert re.search(r"\bFAIL Lv\d+\b", r.stdout), r.stdout[-2000:]


def test_x64_verify_fails_when_marker_is_missing(tmp_path: Path) -> None:
    """マーカー無出力なら `verify_x64.sh` は FAIL。"""
    work = copy_repo(tmp_path)
    stub_script(work / "exploit_x64.py", "import sys\nprint('何も出さない')\n")
    r = run_verify("./verify_x64.sh", work, "--quick")
    assert r.returncode != 0, f"マーカーが出ていないのに exit 0:\n{r.stdout[-2000:]}"
    assert "FAIL あり" in r.stdout


def test_x64_verify_passes_when_every_marker_appears(tmp_path: Path) -> None:
    """全段階のマーカーが出れば `ALL PASS` で exit 0。"""
    work = copy_repo(tmp_path)
    markers = markers_of(work, "levels_x64")
    assert len(markers) >= 20, f"マーカーの抽出に失敗した: {markers}"
    (work / "_markers.json").write_text(json.dumps(markers), encoding="utf-8")
    stub_script(
        work / "exploit_x64.py",
        "import json, sys\n" + PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = level()
print(m.get(lv, ""))
""",
    )
    r = run_verify("./verify_x64.sh", work, "--quick")
    assert r.returncode == 0, f"全段階が成功したのに FAIL:\n{r.stdout[-2000:]}"
    assert "ALL PASS" in r.stdout


def test_x64_lv1_empty_marker_is_not_a_pass(tmp_path: Path) -> None:
    """台帳の Lv1 marker が空のとき、非空出力に一致して PASS にならないこと（T50）。"""
    work = copy_repo(tmp_path)
    lv1 = markers_of(work, "levels_x64")["Lv1"]
    assert lv1, "Lv1 の marker を台帳から取れない"
    reg = work / "levels_x64" / "registry.py"
    src = reg.read_text(encoding="utf-8")
    assert f'"{lv1}"' in src
    reg.write_text(src.replace(f'"{lv1}"', '""', 1), encoding="utf-8")
    stub_script(work / "exploit_x64.py", "import sys\nprint('何か出力する（marker ではない）')\n")

    r = run_verify("./verify_x64.sh", work, "--quick")
    assert r.returncode != 0, f"marker が空なのに exit 0:\n{r.stdout[-2000:]}"
    assert "台帳から marker を取れない" in r.stdout, r.stdout[-2000:]


def test_x64_lv1_traceback_is_not_skipped(tmp_path: Path) -> None:
    """例外で落ちた Lv1 は qemu 制約扱い（SKIP）にしない（T51）。"""
    work = copy_repo(tmp_path)
    stub_script(work / "exploit_x64.py", "import sys\nraise RuntimeError('わざと')\n")
    r = run_verify("./verify_x64.sh", work, "--quick")
    assert r.returncode != 0, f"Traceback を SKIP 扱いにして緑になった:\n{r.stdout[-1500:]}"
    assert "FAIL Lv1" in r.stdout


def test_x64_verify_fails_when_the_flaky_list_is_empty(tmp_path: Path) -> None:
    """台帳から `flaky` を全部消すと「台帳から flaky を取れない」で FAIL する（T55）。"""
    work = copy_repo(tmp_path)
    reg = work / "levels_x64" / "registry.py"
    src = reg.read_text(encoding="utf-8")
    assert '"flaky"' in src
    reg.write_text(re.sub(r'\s*"flaky": \d+,', "", src), encoding="utf-8")
    markers = markers_of(work, "levels_x64")
    (work / "_markers.json").write_text(json.dumps(markers), encoding="utf-8")
    stub_script(
        work / "exploit_x64.py",
        "import json, sys\n" + PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = level()
key = lv if str(lv).startswith("Lv") else f"Lv{lv}"
mark = m.get(key, "")
if mark and mark.startswith("SKIP_"):
    print(f"RESULT: {lv} SKIP  (わざと)")
else:
    print(mark)
    print(f"RESULT: {lv} PASS")
""",
    )
    r = run_verify("./verify_x64.sh", work)
    assert r.returncode != 0, f"flaky が空なのに緑になった:\n{r.stdout[-1500:]}"
    assert "台帳から flaky" in r.stdout, r.stdout[-1500:]
