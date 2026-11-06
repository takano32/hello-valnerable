#!/usr/bin/python3
"""README に書いた「ビルドで決まる数値」が、いまのバイナリと合っているかを見る。

数値を手で直すと次のビルドでまた古くなるので、正は常にバイナリ側に置く。
`make facts` で照合し、`verify.sh` は clean build の直後にこれを回す。

対象は nm / objdump / stat / ソースの `.space` から引ける静的な値だけ。
実行しないと出ない値（1 回のサンプル出力）はここでは扱わない。
バイナリが無い環境（lint はビルド前、テストの一時コピーなど）では、
その項目だけスキップして、照合できた項目だけで判定する。
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"

# 照合する項目が使うバイナリ（1 つでも欠ければその項目はスキップ）
BINS = (
    "hello_aarch64",
    "hello_aarch64_pie",
    "hello_aarch64_static",
    "hello_aarch64_pivot",
    "hello_aarch64_piebrute",
    "x64/hello_srop",
)


def _run(*cmd: str) -> str:
    return subprocess.run(
        cmd, cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout


def symbol(binary: str, name: str) -> int:
    for line in _run("nm", binary).splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] == name:
            return int(parts[0], 16)
    raise SystemExit(f"シンボルが無い: {binary} {name}")


def svc_count(binary: str) -> int:
    return len(re.findall(r"svc\s+#0x0\b", _run("objdump", "-d", binary)))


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


def kib(n: int) -> int:
    return round(n / 1024)


def main() -> int:
    ap = argparse.ArgumentParser(description="README の実測値をバイナリと照合する")
    ap.add_argument("--readme", default=str(README), help="照合する README（既定: リポジトリ直下）")
    args = ap.parse_args()

    readme = Path(args.readme).read_text(encoding="utf-8")
    problems: list[str] = []
    skipped: list[str] = []

    def want(pattern: str, expected: tuple[str, ...], label: str) -> None:
        m = re.search(pattern, readme)
        if not m:
            problems.append(f"{label}: README に記述が見つからない ({pattern})")
        elif m.groups() != expected:
            problems.append(f"{label}: README={m.groups()} バイナリ={expected}")

    def guarded(binaries: tuple[str, ...], label: str, fn) -> None:
        """必要なバイナリが無ければ、その項目だけスキップする。"""
        missing = [b for b in binaries if not (ROOT / b).exists()]
        if missing:
            skipped.append(f"{label}（未ビルド: {' '.join(missing)}）")
            return
        fn()

    def _5_8() -> None:
        want(
            r"`\.space (0x[0-9a-f]+)` を挟んで、非 PIE 版 `(0x[0-9a-f]+)` / PIE 版 `(0x[0-9a-f]+)`",
            (
                hex(aspace()),
                # README は下位 2 バイトで語っている（0x400e14 → 0xe14）
                hex(symbol("hello_aarch64", "gadget_exec_cmd") & 0xFFFF),
                hex(symbol("hello_aarch64_pie", "gadget_exec_cmd") & 0xFFFF),
            ),
            "5.8 .space / gadget_exec_cmd",
        )

    def _5_16() -> None:
        names = ["gadget_set_x0", "gadget_set_x1", "gadget_set_x2", "gadget_set_x8", "gadget_syscall"]
        want(
            r"ガジェット ((?:0x[0-9a-f]+ ){4}0x[0-9a-f]+)",
            (" ".join(hex(symbol("hello_aarch64", n)) for n in names),),
            "5.16 ガジェット列",
        )

    def _5_25() -> None:
        static = ROOT / "hello_aarch64_static"
        want(
            r"ビルドした ([0-9]+KB) のバイナリ",
            (f"{kib(static.stat().st_size)}KB",),
            "5.25 静的リンク版のサイズ",
        )
        want(
            r"`svc #0` は ([0-9]+) 個ある",
            (str(svc_count("hello_aarch64_static")),),
            "5.25 svc の個数",
        )
        # 選んだ `svc #0` は libc.a の __getpid の中にある（+8 の命令を選ぶ）
        m = re.search(r"svc=(0x[0-9a-f]+)（PIE 無し・libc\.so 無し）", readme)
        getpid = symbol("hello_aarch64_static", "__getpid")
        if not m:
            problems.append("5.25 svc の記述が無い")
        elif not getpid <= int(m.group(1), 16) <= getpid + 16:
            problems.append(
                f"5.25 選択した svc: README={m.group(1)} は __getpid={hex(getpid)} の ±16 に無い"
            )

    def _srop() -> None:
        for name in ("gadget_pop_rax", "gadget_syscall"):
            addr = hex(symbol("x64/hello_srop", name))
            if addr not in readme:
                problems.append(f"SROP: {name}={addr} が README に無い")

    guarded(("hello_aarch64", "hello_aarch64_pie"), "5.8", _5_8)
    guarded(("hello_aarch64",), "5.16", _5_16)
    guarded(("hello_aarch64_static",), "5.25", _5_25)
    guarded(
        ("hello_aarch64_pivot",),
        "5.21",
        lambda: want(
            r"stage = (0x[0-9a-f]+)",
            (hex(symbol("hello_aarch64_pivot", "stage")),),
            "5.21 stage",
        ),
    )
    guarded(
        ("hello_aarch64_piebrute",),
        "5.23",
        lambda: want(
            r"win=(0x[0-9a-f]+)（1 回目で当たり）",
            (hex(symbol("hello_aarch64_piebrute", "win")),),
            "5.23 win",
        ),
    )
    guarded(("x64/hello_srop",), "SROP", _srop)

    # 5.26 ret2dlresolve の sym_index は .bss の位置で決まる実行時の値なので、
    # ここでは「記述がある」ことだけ見る。
    if not re.search(r"sym_index=\d+ F=0x[0-9a-f]+", readme):
        problems.append("5.26 sym_index の記述が無い")

    for s in skipped:
        print(f"スキップ: {s}")

    if problems:
        print("README の数値がバイナリと合わない:", file=sys.stderr)
        for p in problems:
            print("  - " + p, file=sys.stderr)
        return 1

    if len(skipped) == 6:
        # 未ビルド（lint はビルド前に走る）。verify.sh は clean build の直後に
        # 呼ぶので、CI と手元の verify では必ず照合される。
        print("未ビルドなので README の数値照合はスキップ（make aarch64 後に再実行）")
        return 0

    print("README のビルド依存値: すべてバイナリと一致")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
