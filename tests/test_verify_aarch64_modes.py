"""aarch64 `verify.sh` のフル検証・10回集計・`--repeat`・`--assert-skips` メタテスト（T61/T62）。"""

from __future__ import annotations

import json
from pathlib import Path

from verify_meta_helpers import (
    PARSE_LEVEL,
    copy_repo,
    markers_of,
    run_verify,
    stub_script,
    write_aarch64_marker_stub,
)


def test_aarch64_verify_full_runs_ten_trial_tally_and_passes(tmp_path: Path) -> None:
    """--quick 無しで 10回集計経路を実際に通し、flaky 各段階が 10/10 で PASS すること（T61）。"""
    work = copy_repo(tmp_path)
    write_aarch64_marker_stub(work)
    r = run_verify("./verify.sh", work)
    assert r.returncode == 0, f"フル検証が落ちた:\n{r.stdout[-2000:]}"
    assert "ALL PASS (skip=0" in r.stdout
    assert "Lv5 成功率 10/10" in r.stdout


def test_aarch64_verify_full_fails_when_flaky_below_min_ok(tmp_path: Path) -> None:
    """--quick 無しの 10回集計で MIN_OK 未満なら FAIL し、失敗ログだけ残すこと（T61 / T49）。"""
    work = copy_repo(tmp_path)
    markers = markers_of(work, "levels_aarch64")
    (work / "_markers.json").write_text(json.dumps(markers), encoding="utf-8")
    (work / "_counts.json").write_text("{}", encoding="utf-8")
    stub_script(
        work / "exploit_aarch64.py",
        "import json, sys\nfrom pathlib import Path\n" + PARSE_LEVEL + """
m = json.load(open("_markers.json"))
cpath = Path("_counts.json")
counts = json.loads(cpath.read_text())
lv = str(level()).removeprefix("Lv")
counts[lv] = counts.get(lv, 0) + 1
cpath.write_text(json.dumps(counts))
if lv == "5" and counts[lv] in (3, 4):
    print(f"simulated flaky failure on call {counts[lv]}")
    sys.exit(1)
print(m.get(f"Lv{lv}", ""))
""",
    )
    r = run_verify("./verify.sh", work)
    assert r.returncode != 0, f"Lv5 が 8/10 なのに PASS した:\n{r.stdout[-2000:]}"
    assert "Lv5 成功率 8/10" in r.stdout
    assert "FAIL あり" in r.stdout
    assert len(list((work / "_logs").glob("Lv5_fail_*.log"))) == 2


def test_aarch64_verify_repeat_catches_second_attempt_failure(tmp_path: Path) -> None:
    """--repeat 2（--quick 無し）で 1回目 PASS・2回目 FAIL の段階を逃さず FAIL にすること（T61）。"""
    work = copy_repo(tmp_path)
    markers = markers_of(work, "levels_aarch64")
    (work / "_markers.json").write_text(json.dumps(markers), encoding="utf-8")
    (work / "_counts.json").write_text("{}", encoding="utf-8")
    stub_script(
        work / "exploit_aarch64.py",
        "import json, sys\nfrom pathlib import Path\n" + PARSE_LEVEL + """
m = json.load(open("_markers.json"))
cpath = Path("_counts.json")
counts = json.loads(cpath.read_text())
lv = str(level()).removeprefix("Lv")
counts[lv] = counts.get(lv, 0) + 1
cpath.write_text(json.dumps(counts))
if lv == "11" and counts[lv] == 2:
    print("failed on repeat attempt 2")
    sys.exit(1)
print(m.get(f"Lv{lv}", ""))
""",
    )
    r = run_verify("./verify.sh", work, "--repeat", "2")
    assert r.returncode != 0, f"--repeat 2 の2回目失敗を見逃した:\n{r.stdout[-2000:]}"
    assert "Lv11 FAIL" in r.stdout
    assert "2 回目" in r.stdout


def test_aarch64_verify_assert_skips_passes_on_clean_failure_and_fails_on_pass(tmp_path: Path) -> None:
    """--assert-skips で純粋な失敗は許可し、SKIP 対象が通ったら FAIL にすること（T61 / T62）。"""
    work = copy_repo(tmp_path)
    markers = markers_of(work, "levels_aarch64")
    (work / "_markers.json").write_text(json.dumps(markers), encoding="utf-8")
    stub_script(
        work / "exploit_aarch64.py",
        "import json, sys\n" + PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = str(level()).removeprefix("Lv")
if lv == "14":
    print("SROP blocked under qemu (simulated)")
    sys.exit(1)
print(m.get(f"Lv{lv}", ""))
""",
    )
    r = run_verify(
        "./verify.sh",
        work,
        "--quick",
        "--assert-skips",
        extra_env={"SKIP_LEVELS": "14", "SKIP_REASON": "qemu limitation"},
    )
    assert r.returncode == 0, f"正当な SKIP_LEVELS=14 なのに FAIL:\n{r.stdout[-2000:]}"
    assert "ALL PASS (skip=1: SKIP_LEVELS で宣言した段階のみ" in r.stdout
    assert "Lv14 は期待どおり失敗" in r.stdout

    write_aarch64_marker_stub(work)
    r2 = run_verify(
        "./verify.sh",
        work,
        "--quick",
        "--assert-skips",
        extra_env={"SKIP_LEVELS": "14", "SKIP_REASON": "qemu limitation"},
    )
    assert r2.returncode != 0, f"SKIP_LEVELS=14 が通ったのに exit 0:\n{r2.stdout[-2000:]}"
    assert "SKIP 指定なのに通った" in r2.stdout


def test_aarch64_verify_assert_skips_rejects_missing_binary_or_traceback(tmp_path: Path) -> None:
    """対象バイナリ欠落や Traceback/FileNotFoundError を SKIP の根拠として許さないこと（T62）。"""
    work = copy_repo(tmp_path)
    markers = markers_of(work, "levels_aarch64")
    (work / "_markers.json").write_text(json.dumps(markers), encoding="utf-8")
    stub_script(
        work / "exploit_aarch64.py",
        "import json, sys\n" + PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = str(level()).removeprefix("Lv")
if lv == "14":
    raise FileNotFoundError("hello_aarch64_big missing")
print(m.get(f"Lv{lv}", ""))
""",
    )
    r = run_verify(
        "./verify.sh",
        work,
        "--quick",
        "--assert-skips",
        extra_env={"SKIP_LEVELS": "14", "SKIP_REASON": "qemu limitation"},
    )
    assert r.returncode != 0, f"Traceback なのに SKIP の根拠に通ってしまった:\n{r.stdout[-2000:]}"
    assert "環境制約以外のエラーで落ちた" in r.stdout

    stub_script(
        work / "exploit_aarch64.py",
        "import json, sys\nfrom pathlib import Path\n" + PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = str(level()).removeprefix("Lv")
if lv == "23":
    Path("hello_aarch64_big").unlink(missing_ok=True)
if lv == "14":
    print("SROP blocked")
    sys.exit(1)
print(m.get(f"Lv{lv}", ""))
""",
    )
    r2 = run_verify(
        "./verify.sh",
        work,
        "--quick",
        "--assert-skips",
        extra_env={"SKIP_LEVELS": "14", "SKIP_REASON": "qemu limitation"},
    )
    assert r2.returncode != 0, f"hello_aarch64_big 欠落なのに緑になった:\n{r2.stdout[-2000:]}"
    assert "対象バイナリ" in r2.stdout
