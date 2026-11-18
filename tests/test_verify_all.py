"""`tools/verify_all.sh` の並列実行・失敗検出・同時起動隔離メタテスト（T171 / T453）。"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from verify_meta_helpers import copy_repo, stub_script


def _write_three_verify_stubs(work: Path, bodies: dict[str, str]) -> None:
    """3 本の verify スクリプトを最小スタブで差し替える。"""
    for script, body in bodies.items():
        stub_script(work / script, "#!/bin/bash\n" + body)


def test_verify_all_passes_when_all_three_succeed(tmp_path: Path) -> None:
    """3 本すべて成功し問題行が無ければ `== <arch>: OK` を出して exit 0。"""
    work = copy_repo(tmp_path)
    _write_three_verify_stubs(
        work,
        {
            "verify.sh": "echo 'ALL PASS (skip=0)'\n",
            "verify_x64.sh": "echo 'PASS=23 FAIL=0 SKIP=0'\n",
            "verify_armhf.sh": "echo 'PASS=20 FAIL=0 SKIP=3'\n",
        },
    )
    r = subprocess.run(
        [str(work / "tools" / "verify_all.sh"), "--quick"],
        cwd=work,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    for arch in ("aarch64", "x64", "armhf"):
        assert f"== {arch}: OK" in r.stdout


def test_verify_all_detects_nonzero_and_silent_fail_patterns(tmp_path: Path) -> None:
    """非 0 終了や `exit 0` 紛れの `FAIL=[1-9]` / `Traceback` を確実に捕捉すること。"""
    work = copy_repo(tmp_path)
    _write_three_verify_stubs(
        work,
        {
            "verify.sh": "echo 'ALL PASS'\n",
            "verify_x64.sh": "echo 'FAIL=1'\nexit 0\n",
            "verify_armhf.sh": "echo 'boom'\nexit 1\n",
        },
    )
    r = subprocess.run(
        [str(work / "tools" / "verify_all.sh"), "--quick"],
        cwd=work,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r.returncode != 0, r.stdout + r.stderr
    assert "== x64: OK" in r.stdout
    assert "x64 のログ末尾" in r.stdout
    assert "== armhf: FAILED" in r.stdout


def test_verify_all_isolates_concurrent_invocations(tmp_path: Path) -> None:
    """2 回同時起動しても `.verify-all/run-*` が分離され互いのログを上書きしない（T171）。"""
    work = copy_repo(tmp_path)
    _write_three_verify_stubs(
        work,
        {
            "verify.sh": "sleep 0.1; echo \"run-$$:$LOGDIR\"\n",
            "verify_x64.sh": "echo \"run-$$:$LOGDIR\"\n",
            "verify_armhf.sh": "echo \"run-$$:$LOGDIR\"\n",
        },
    )
    p1 = subprocess.Popen(
        [str(work / "tools" / "verify_all.sh"), "--quick"],
        cwd=work,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=dict(os.environ),
    )
    p2 = subprocess.Popen(
        [str(work / "tools" / "verify_all.sh"), "--quick"],
        cwd=work,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=dict(os.environ),
    )
    out1, err1 = p1.communicate(timeout=30)
    out2, err2 = p2.communicate(timeout=30)
    assert p1.returncode == 0, out1 + err1
    assert p2.returncode == 0, out2 + err2
    runs = sorted(p.name for p in (work / ".verify-all").iterdir() if p.is_dir())
    assert len(runs) == 2, f"同時実行のログディレクトリが分離されていない: {runs}"
