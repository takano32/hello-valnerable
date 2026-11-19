"""armhf `verify_armhf.sh` のメタテスト（T55 / T58 / T63）。"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest
from verify_meta_helpers import (
    FAIL_STUB,
    PARSE_LEVEL,
    SILENT_STUB,
    copy_repo,
    markers_of,
    run_verify,
    stub_script,
)

requires_qemu_arm = pytest.mark.skipif(shutil.which("qemu-arm") is None, reason="qemu-arm が無い")


@requires_qemu_arm
def test_armhf_verify_fails_when_stage_exits_nonzero(tmp_path: Path) -> None:
    """段階失敗時に `verify_armhf.sh` が非 0 で終わること。"""
    work = copy_repo(tmp_path)
    stub_script(work / "exploit_armhf.py", FAIL_STUB)
    r = run_verify("./verify_armhf.sh", work, "--quick")
    assert r.returncode != 0, f"失敗した段階があるのに exit 0:\n{r.stdout[-2000:]}"
    assert re.search(r"FAIL=(?!0\b)\d+", r.stdout), r.stdout[-2000:]
    assert re.search(r"\bFAIL Lv\d+\b", r.stdout), r.stdout[-2000:]


@requires_qemu_arm
def test_armhf_verify_fails_when_result_line_is_missing(tmp_path: Path) -> None:
    """armhf は `RESULT: LvN PASS|SKIP` を見る。rc=0 だけでは通さない。"""
    work = copy_repo(tmp_path)
    stub_script(work / "exploit_armhf.py", SILENT_STUB)
    r = run_verify("./verify_armhf.sh", work, "--quick")
    assert r.returncode != 0, f"RESULT 行が無いのに exit 0:\n{r.stdout[-2000:]}"


@requires_qemu_arm
def test_armhf_verify_passes_when_every_stage_reports_pass(tmp_path: Path) -> None:
    """全段階が PASS/既定 SKIP を返せば `FAIL=0` で exit 0。"""
    work = copy_repo(tmp_path)
    markers = markers_of(work, "levels_armhf")
    (work / "_markers.json").write_text(json.dumps(markers), encoding="utf-8")
    stub_script(
        work / "exploit_armhf.py",
        "import json, sys\n" + PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = level()
mark = m.get(lv, "")
if mark and mark.startswith("SKIP_"):
    print(f"RESULT: {lv} SKIP  (わざと)")
else:
    print(mark)
    print(f"RESULT: {lv} PASS")
""",
    )
    r = run_verify("./verify_armhf.sh", work, "--quick")
    assert r.returncode == 0, f"全段階が成功したのに FAIL:\n{r.stdout[-2000:]}"
    assert "FAIL=0" in r.stdout


def test_armhf_undeclared_skip_fails(tmp_path: Path) -> None:
    """宣言していない段階が SKIP したら FAIL（T58）。"""
    work = copy_repo(tmp_path)
    markers = markers_of(work, "levels_armhf")
    reg = work / "levels_armhf" / "registry.py"
    src = reg.read_text(encoding="utf-8")
    assert f'"{markers["Lv5"]}"' in src
    reg.write_text(src.replace(f'"{markers["Lv5"]}"', '"SKIP_LV5"', 1), encoding="utf-8")

    body = "import json, sys\n" + PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = level()
if lv == "Lv5":
    print("RESULT: Lv5 SKIP  (わざと)")
else:
    print(m.get(lv, ""))
    print(f"RESULT: {lv} PASS")
"""
    (work / "_markers.json").write_text(json.dumps(markers), encoding="utf-8")
    stub_script(work / "exploit_armhf.py", body)
    r = run_verify("./verify_armhf.sh", work, "--quick")
    assert r.returncode != 0, f"未宣言の SKIP で緑になった:\n{r.stdout[-1500:]}"
    assert "宣言していない段階が SKIP した" in r.stdout, r.stdout[-1500:]


def test_armhf_verify_fails_when_the_flaky_list_is_empty(tmp_path: Path) -> None:
    """台帳の `flaky` を空にすると FAIL する（T55）。"""
    work = copy_repo(tmp_path)
    reg = work / "levels_armhf" / "registry.py"
    src = reg.read_text(encoding="utf-8")
    assert '"flaky"' in src
    reg.write_text(re.sub(r'\s*"flaky": \d+,', "", src), encoding="utf-8")
    markers = markers_of(work, "levels_armhf")
    (work / "_markers.json").write_text(json.dumps(markers), encoding="utf-8")
    stub_script(
        work / "exploit_armhf.py",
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
    r = run_verify("./verify_armhf.sh", work)
    assert r.returncode != 0, f"flaky が空なのに緑になった:\n{r.stdout[-1500:]}"
    assert "台帳から flaky" in r.stdout, r.stdout[-1500:]


@requires_qemu_arm
def test_armhf_verify_assert_skips_passes_when_declared_skips_match(tmp_path: Path) -> None:
    """armhf --assert-skips で EXPECTED_SKIPS 全段階が実際に SKIP 扱いになるときのみ PASS（T63）。"""
    work = copy_repo(tmp_path)
    markers = markers_of(work, "levels_armhf")
    (work / "_markers.json").write_text(json.dumps(markers), encoding="utf-8")
    stub_script(
        work / "exploit_armhf.py",
        "import json, sys\n" + PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = level()
mark = m.get(lv, "")
if mark and mark.startswith("SKIP_"):
    print(f"RESULT: {lv} SKIP  (わざと)")
else:
    print(mark)
    print(f"RESULT: {lv} PASS")
""",
    )
    r = run_verify("./verify_armhf.sh", work, "--quick", "--assert-skips")
    assert r.returncode == 0, f"armhf --assert-skips が FAIL:\n{r.stdout[-2000:]}"
    assert "実測で SKIP の根拠を確認済み" in r.stdout


@requires_qemu_arm
def test_armhf_verify_assert_skips_fails_on_pass_or_traceback_or_missing_binary(tmp_path: Path) -> None:
    """armhf --assert-skips で SKIP 対象が PASS・Traceback・バイナリ欠落なら FAIL すること（T63）。"""
    work = copy_repo(tmp_path)
    markers = markers_of(work, "levels_armhf")
    (work / "_markers.json").write_text(json.dumps(markers), encoding="utf-8")

    # (1) SKIP 対象の Lv14 が Traceback を出した場合は FAIL
    stub_script(
        work / "exploit_armhf.py",
        "import json, sys\n" + PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = level()
mark = m.get(lv, "")
if lv == "Lv14":
    print("Traceback (most recent call last):")
    print("RESULT: Lv14 SKIP  (わざと)")
elif mark and mark.startswith("SKIP_"):
    print(f"RESULT: {lv} SKIP  (わざと)")
else:
    print(mark)
    print(f"RESULT: {lv} PASS")
""",
    )
    r_tb = run_verify("./verify_armhf.sh", work, "--quick", "--assert-skips")
    assert r_tb.returncode != 0, f"Traceback なのに --assert-skips が PASS:\n{r_tb.stdout[-2000:]}"
    assert "環境制約以外のエラーで落ちた" in r_tb.stdout

    # (2) 実行後に SKIP 対象バイナリが欠落していたら FAIL
    stub_script(
        work / "exploit_armhf.py",
        "import json, sys\nfrom pathlib import Path\n" + PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = level()
mark = m.get(lv, "")
if lv == "Lv23":
    Path("hello_armhf_win").unlink(missing_ok=True)
if mark and mark.startswith("SKIP_"):
    print(f"RESULT: {lv} SKIP  (わざと)")
else:
    print(mark)
    print(f"RESULT: {lv} PASS")
""",
    )
    r_bin = run_verify("./verify_armhf.sh", work, "--quick", "--assert-skips")
    assert r_bin.returncode != 0, f"バイナリ欠落なのに --assert-skips が PASS:\n{r_bin.stdout[-2000:]}"
    assert "対象バイナリ" in r_bin.stdout
