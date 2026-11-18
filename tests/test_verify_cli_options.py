"""3本の verify スクリプトに対する高速 CLI オプション検査（T64）。"""

from __future__ import annotations

import subprocess

import pytest
from verify_meta_helpers import REPO


@pytest.mark.parametrize("script", ["verify.sh", "verify_x64.sh", "verify_armhf.sh"])
@pytest.mark.parametrize(
    "argv", [["--assert-skip"], ["--unknown-flag"], ["--repeat", "0"], ["--repeat"]]
)
def test_verify_scripts_reject_unknown_or_bad_options(script: str, argv: list[str]) -> None:
    """typo したフラグ（例: --assert-skip）を黙って握りつぶさず exit 2 で止める（T64）。"""
    r = subprocess.run(
        [str(REPO / script), *argv],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert r.returncode == 2, f"{script} {argv} が exit 2 で終わらなかった (rc={r.returncode}): {r.stderr}"
    assert "usage:" in r.stderr
