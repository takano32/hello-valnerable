#!/usr/bin/python3
"""README に書いた「ビルドで決まる数値」が、いまのバイナリと合っているかを見る。

数値を手で直すと次のビルドでまた古くなるので、正は常にバイナリ側に置く。
`make facts` で照合し、`verify.sh` は clean build の直後にこれを回す。

対象は nm / objdump / ソースの `.space` から引ける、このリポジトリ自身が決める値だけ。
`hello_aarch64_static` のサイズや `__getpid` の位置は**リンクする libc.a 次第**で環境ごとに
変わる（実測: 手元 701KB / `0x40b440`、CI の aarch64 ランナー 694KB / `0x40b300`）ので、
照合の対象外にして README 側に「そのビルドでの実測」と書く。
実行しないと出ない値（1 回のサンプル出力）はここでは扱わない。
バイナリが無い環境（lint はビルド前、テストの一時コピーなど）では、
その項目だけスキップして、照合できた項目だけで判定する。
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"


def _run(*cmd: str) -> str:
    env = {**os.environ, "LC_ALL": "C"}
    return subprocess.run(
        cmd, cwd=ROOT, env=env, check=True, capture_output=True, text=True
    ).stdout


def symbol(binary: str, name: str) -> int:
    for line in _run("nm", binary).splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] == name:
            return int(parts[0], 16)
    raise SystemExit(f"シンボルが無い: {binary} {name}")


def aspace() -> int:
    """詰め物の `.space`（一番大きいもの）。"""
    vals = []
    for line in (ROOT / "gadgets_aarch64.S").read_text(encoding="utf-8").splitlines():
        m = re.match(r"\s*\.space\s+(0x[0-9a-fA-F]+|\d+)\s*$", line)
        if m:
            vals.append(int(m.group(1), 0))
    if not vals:
        raise SystemExit("gadgets_aarch64.S に .space が無い")
    return max(vals)


def _want(readme: str, problems: list[str], pattern: str, expected: tuple[str, ...], label: str) -> None:
    """README 中の正規表現キャプチャとバイナリ実測値の一致を検証する。"""
    m = re.search(pattern, readme)
    if not m:
        problems.append(f"{label}: README に記述が見つからない ({pattern})")
    elif m.groups() != expected:
        problems.append(f"{label}: README={m.groups()} バイナリ={expected}")


def _collect_facts(readme: str) -> tuple[int, list[str], list[str]]:
    """ビルド済みバイナリが存在する項目だけ照合し、(件数, skip一覧, 問題一覧) を返す。"""
    problems: list[str] = []
    skipped: list[str] = []
    groups = 0

    def guarded(binaries: tuple[str, ...], label: str, fn) -> None:
        nonlocal groups
        groups += 1
        missing = [b for b in binaries if not (ROOT / b).exists()]
        if missing:
            skipped.append(f"{label}（未ビルド: {' '.join(missing)}）")
            return
        fn()

    guarded(("hello_aarch64", "hello_aarch64_pie"), "5.8", lambda: _want(
        readme, problems,
        r"`\.space (0x[0-9a-f]+)` を挟んで、非 PIE 版 `(0x[0-9a-f]+)` / PIE 版 `(0x[0-9a-f]+)`",
        (
            hex(aspace()),
            # README は下位 2 バイトで語っている（0x400e14 → 0xe14）
            hex(symbol("hello_aarch64", "gadget_exec_cmd") & 0xFFFF),
            hex(symbol("hello_aarch64_pie", "gadget_exec_cmd") & 0xFFFF),
        ),
        "5.8 .space / gadget_exec_cmd",
    ))
    guarded(("hello_aarch64",), "5.16", lambda: _want(
        readme, problems,
        r"ガジェット ((?:0x[0-9a-f]+ ){4}0x[0-9a-f]+)",
        (" ".join(hex(symbol("hello_aarch64", n)) for n in (
            "gadget_set_x0", "gadget_set_x1", "gadget_set_x2", "gadget_set_x8", "gadget_syscall"
        )),),
        "5.16 ガジェット列",
    ))
    guarded(("hello_aarch64_pivot",), "5.21", lambda: _want(
        readme, problems, r"stage = (0x[0-9a-f]+)",
        (hex(symbol("hello_aarch64_pivot", "stage")),), "5.21 stage",
    ))
    guarded(("hello_aarch64_piebrute",), "5.23", lambda: _want(
        readme, problems, r"win=(0x[0-9a-f]+)（1 回目で当たり）",
        (hex(symbol("hello_aarch64_piebrute", "win")),), "5.23 win",
    ))
    guarded(("x64/hello_srop",), "SROP", lambda: [
        problems.append(f"SROP: {name}={addr} が README に無い")
        for name in ("gadget_pop_rax", "gadget_syscall")
        if (addr := hex(symbol("x64/hello_srop", name))) not in readme
    ])

    # 5.26 ret2dlresolve の sym_index は .bss の位置で決まる実行時の値なので、
    # ここでは「記述がある」ことだけ見る。
    if not re.search(r"sym_index=\d+ F=0x[0-9a-f]+", readme):
        problems.append("5.26 sym_index の記述が無い")
    return groups, skipped, problems


def main() -> int:
    """README の実測値をビルド済みバイナリと照合して終了コードを返す。"""
    ap = argparse.ArgumentParser(description="README の実測値をバイナリと照合する")
    ap.add_argument("--readme", default=str(README), help="照合する README（既定: リポジトリ直下）")
    args = ap.parse_args()

    readme = Path(args.readme).read_text(encoding="utf-8")
    groups, skipped, problems = _collect_facts(readme)

    for s in skipped:
        print(f"スキップ: {s}")

    if problems:
        print("README の数値がバイナリと合わない:", file=sys.stderr)
        for p in problems:
            print("  - " + p, file=sys.stderr)
        return 1

    if groups and len(skipped) == groups:
        # 未ビルド（lint はビルド前に走る）。verify.sh は clean build の直後に
        # 呼ぶので、CI と手元の verify では必ず照合される。
        print("未ビルドなので README の数値照合はスキップ（make aarch64 後に再実行）")
        return 0

    print("README のビルド依存値: すべてバイナリと一致")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
