"""親が pty の slave を持ち続けると、子の死を master で検知できない。

T38 の再現と回帰。`os.read(master)` は子が終了しても slave が親側に開いたままだと
ブロックしたままになり、`select` も readable を返さない（実測: 子の死後 180 秒待ち）。
`read_for()` は自分のタイムアウトで必ず戻るので、段階の失敗が「遅い」だけに見える。

ここでは段階の実装そのものではなく、仕組みを直接測る。
  1. slave を親でも閉じる → 子の終了で master が readable になり、EOF/EIO が来る
  2. slave を親が持ち続ける → readable にならない（＝検知できない）
  3. levels_x64 の 3 ファイルが Popen 直後に slave を閉じている（構造の回帰）
"""

from __future__ import annotations

import os
import pty
import re
import select
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from levels_x64.common import read_for  # noqa: E402


def _dead_child_on_pty(close_slave_in_parent: bool) -> tuple[int, int, subprocess.Popen]:
    """PTY 経由で即終了する子プロセスを起動し、親側 slave close 有無ごとの `(m, s, p)` を返す。"""
    m, s = pty.openpty()
    p = subprocess.Popen(
        [sys.executable, "-c", "pass"], stdin=s, stdout=s, stderr=s, close_fds=True
    )
    if close_slave_in_parent:
        os.close(s)
    p.wait(timeout=10)
    time.sleep(0.2)          # 子の終了が master に伝わるのを待つ
    return m, s, p


def test_closed_slave_makes_child_exit_visible() -> None:
    """親側が slave を閉じれば、子の終了後に master が即 readable になること。"""
    m, _s, _p = _dead_child_on_pty(close_slave_in_parent=True)
    try:
        r, _, _ = select.select([m], [], [], 2.0)
        assert r == [m], "slave を閉じたのに master が readable にならない（EOF が来ていない）"
        # 読み出しは b""（EOF）か EIO。どちらでも「もう読む物が無い」と分かる
        try:
            assert os.read(m, 4096) == b""
        except OSError as e:
            assert e.errno == 5, e     # EIO
    finally:
        os.close(m)


def test_open_slave_hides_child_exit() -> None:
    """親が slave を開いたままだと子終了後も master に EOF が届かない対照確認。"""
    m, s, _p = _dead_child_on_pty(close_slave_in_parent=False)
    try:
        r, _, _ = select.select([m], [], [], 0.5)
        assert r == [], "slave を親が持っているのに readable になった（前提が変わった）"
        # read_for 相当（select + read）でも読めないことを確かめる。
        assert read_for(m, 0.2) == b""
    finally:
        os.close(m)
        os.close(s)


@pytest.mark.parametrize(
    "rel",
    [
        "levels_x64/lv02_aslr.py",
        "levels_x64/lv04_default_prot.py",
        "levels_x64/lv05_fmt_leak.py",
        "levels_x64/lv06_read_leak.py",
        "levels_x64/lv07_ret2win.py",
        "levels_x64/lv23_int_index.py",
    ],
)
def test_level_closes_slave_right_after_popen(rel: str) -> None:
    """PTY を使う各段階が Popen 直後に親側 `slave_fd` を 1 回だけ閉じること（T281）。"""
    src = (ROOT / rel).read_text(encoding="utf-8")
    lines = src.splitlines()
    popen = next(i for i, ln in enumerate(lines) if "subprocess.Popen(" in ln)
    popen_block = "\n".join(lines[popen:popen + 3])
    assert "start_new_session=True" in popen_block, (
        "PTY 子プロセスに start_new_session=True が無い（timeout 配下で /bin/sh が親の /dev/tty を触り SIGTTIN で停止する）"
    )
    rest = lines[popen + 1:]
    # 閉じるのは 1 回だけ（二重 close は EBADF で落ちる）、しかも Popen のすぐ後
    closes = [i for i, ln in enumerate(rest) if re.search(r"os\.close\(slave_fd\)", ln)]
    assert len(closes) == 1, f"slave の close が {len(closes)} 回ある"
    assert closes[0] <= 4, "Popen 直後ではなく、後片付けの側で閉じている"
