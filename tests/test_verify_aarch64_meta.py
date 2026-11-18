"""aarch64 `verify.sh` の `--quick`・終了コード・マーカー接頭辞判定メタテスト。"""

from __future__ import annotations

import json
import re
from pathlib import Path

from verify_meta_helpers import (
    FAIL_STUB,
    PARSE_LEVEL,
    SILENT_STUB,
    copy_repo,
    markers_of,
    run_verify,
    stub_script,
    write_aarch64_marker_stub,
)


def test_aarch64_verify_fails_when_stage_exits_nonzero(tmp_path: Path) -> None:
    """非 0 終了の段階があれば `verify.sh --quick` も非 0 で FAIL を出す。"""
    work = copy_repo(tmp_path)
    stub_script(work / "exploit_aarch64.py", FAIL_STUB)
    r = run_verify("./verify.sh", work, "--quick")
    assert r.returncode != 0, f"失敗した段階があるのに exit 0:\n{r.stdout[-2000:]}"
    assert "FAIL あり" in r.stdout
    assert re.search(r"\bLv\d+ FAIL\b", r.stdout), r.stdout[-2000:]


def test_aarch64_verify_fails_when_marker_is_missing(tmp_path: Path) -> None:
    """rc=0 でもマーカーが無ければ FAIL。rc だけで判定する退行を止める。"""
    work = copy_repo(tmp_path)
    stub_script(work / "exploit_aarch64.py", SILENT_STUB)
    r = run_verify("./verify.sh", work, "--quick")
    assert r.returncode != 0, f"マーカーが出ていないのに exit 0:\n{r.stdout[-2000:]}"
    assert "FAIL あり" in r.stdout
    assert re.search(r"\bLv\d+ FAIL\b", r.stdout), r.stdout[-2000:]


def test_aarch64_verify_passes_when_every_marker_appears(tmp_path: Path) -> None:
    """全段階のマーカーが出れば `ALL PASS` で exit 0。"""
    work = copy_repo(tmp_path)
    write_aarch64_marker_stub(work)
    r = run_verify("./verify.sh", work, "--quick")
    assert r.returncode == 0, f"全段階が成功したのに FAIL:\n{r.stdout[-2000:]}"
    assert "ALL PASS (skip=0" in r.stdout


def test_aarch64_prefix_marker_does_not_satisfy_the_longer_one(tmp_path: Path) -> None:
    """Lv12 のログに接頭辞 `PWNED_AARCH64_LV1` だけ出ても Lv12 は FAIL（T57）。"""
    work = copy_repo(tmp_path)
    markers = markers_of(work, "levels_aarch64")
    assert markers["Lv1"] == "PWNED_AARCH64_LV1"
    assert markers["Lv12"].startswith("PWNED_AARCH64_LV1")
    markers["Lv12"] = "PWNED_AARCH64_LV1"
    (work / "_markers.json").write_text(json.dumps(markers), encoding="utf-8")
    stub_script(
        work / "exploit_aarch64.py",
        "import json, sys\n" + PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = level()
print(m.get(lv if str(lv).startswith("Lv") else f"Lv{lv}", ""))
""",
    )
    r = run_verify("./verify.sh", work, "--quick")
    assert r.returncode != 0, f"接頭辞だけの出力で通ってしまった:\n{r.stdout[-1500:]}"
    assert "Lv12 FAIL" in r.stdout
