#!/usr/bin/python3
"""README に書いた「ビルドで決まる数値」が、いまのバイナリと合っているかを見る。

数値を手で直すと次のビルドでまた古くなるので、正は常にバイナリ側に置く。
`make facts`（`--require-all`）で 3 アーキ全項目を無条件照合し、
`verify.sh` / `verify_x64.sh` / `verify_armhf.sh` はそれぞれのアーキ分を `--arch` で
必須照合する（T82 / T83 / T84）。

対象は nm / readelf / ソースの `.space` から引ける、このリポジトリ自身が決める値だけ。
`hello_aarch64_static` のサイズや `__getpid` の位置は**リンクする libc.a 次第**で環境ごとに
変わる（実測: 手元 701KB / `0x40b440`、CI の aarch64 ランナー 694KB / `0x40b300`）ので、
照合の対象外にして README 側に「そのビルドでの実測」と書く。
実行しないと出ない値（1 回のサンプル出力）はここでは扱わない。
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = ROOT / "tools"
for _p in (str(ROOT), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from doc_files import read_all_docs  # noqa: E402

README = ROOT / "README.md"


def _run(*cmd: str) -> str:
    env = {**os.environ, "LC_ALL": "C"}
    return subprocess.run(
        cmd, cwd=ROOT, env=env, check=True, capture_output=True, text=True
    ).stdout


def symbol(binary: str, name: str) -> int:
    """`nm` の出力からシンボル `name` のアドレスを整数で返す。"""
    for line in _run("nm", binary).splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] == name:
            return int(parts[0], 16)
    raise SystemExit(f"シンボルが無い: {binary} {name}")


def section_addr(binary: str, sect: str) -> int:
    """`readelf -WS` の出力からセクション `sect` の先頭アドレスを整数で返す。"""
    for line in _run("readelf", "-WS", binary).splitlines():
        parts = line.split()
        if sect in parts:
            idx = parts.index(sect)
            if idx + 2 < len(parts):
                return int(parts[idx + 2], 16)
    raise SystemExit(f"セクションが無い: {binary} {sect}")


def reloc_offset(binary: str, sym_prefix: str) -> int:
    """`readelf -Wr` の出力から `sym_prefix` の GOT スロットアドレスを整数で返す。"""
    for line in _run("readelf", "-Wr", binary).splitlines():
        parts = line.split()
        if len(parts) >= 5 and (parts[4] == sym_prefix or parts[4].startswith(sym_prefix + "@")):
            return int(parts[0], 16)
    raise SystemExit(f"リロケーションが無い: {binary} {sym_prefix}")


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


def _collect_facts(readme: str, target_arch: str | None = None) -> tuple[int, list[str], list[str]]:
    """ビルド済みバイナリを照合し、(件数, skip一覧, 問題一覧) を返す。"""
    problems: list[str] = []
    skipped: list[str] = []
    groups = 0

    def guarded(arch: str, binaries: tuple[str, ...], label: str, fn) -> None:
        nonlocal groups
        if target_arch and arch != target_arch:
            return
        groups += 1
        missing = [b for b in binaries if not (ROOT / b).exists()]
        if missing:
            skipped.append(f"{label}（未ビルド: {' '.join(missing)}）")
            return
        fn()

    # --- aarch64 ---
    guarded("aarch64", ("hello_aarch64", "hello_aarch64_pie"), "5.8", lambda: _want(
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
    guarded("aarch64", ("hello_aarch64",), "5.16", lambda: _want(
        readme, problems,
        r"ガジェット ((?:0x[0-9a-f]+ ){4}0x[0-9a-f]+)",
        (" ".join(hex(symbol("hello_aarch64", n)) for n in (
            "gadget_set_x0", "gadget_set_x1", "gadget_set_x2", "gadget_set_x8", "gadget_syscall"
        )),),
        "5.16 ガジェット列",
    ))
    guarded("aarch64", ("hello_aarch64_pivot",), "5.21", lambda: _want(
        readme, problems, r"stage = (0x[0-9a-f]+)",
        (hex(symbol("hello_aarch64_pivot", "stage")),), "5.21 stage",
    ))
    guarded("aarch64", ("hello_aarch64_piebrute",), "5.23", lambda: _want(
        readme, problems, r"win=(0x[0-9a-f]+)（1 回目で当たり）",
        (hex(symbol("hello_aarch64_piebrute", "win")),), "5.23 win",
    ))

    # --- x64 ---
    guarded("x64", ("x64/hello_srop",), "SROP", lambda: [
        problems.append(f"SROP: {name}={addr} が README に無い")
        for name in ("gadget_pop_rax", "gadget_syscall")
        if (addr := hex(symbol("x64/hello_srop", name))) not in readme
    ])
    guarded("x64", ("x64/hello_pivot",), "x64 Lv16 pivot", lambda: _want(
        readme, problems,
        r"stage=(0x[0-9a-f]+) vuln=(0x[0-9a-f]+) middle=(0x[0-9a-f]+)",
        (
            hex(symbol("x64/hello_pivot", "stage")),
            hex(symbol("x64/hello_pivot", "vuln")),
            hex(symbol("x64/hello_pivot", "middle")),
        ),
        "x64 Lv16 stage/vuln/middle",
    ))
    guarded("x64", ("x64/hello_dl",), "x64 Lv21 dlresolve", lambda: _want(
        readme, problems,
        r"stage=(0x[0-9a-f]+) plt0=(0x[0-9a-f]+) chain=",
        (
            hex(symbol("x64/hello_dl", "stage")),
            hex(section_addr("x64/hello_dl", ".plt")),
        ),
        "x64 Lv21 stage/plt0",
    ))

    # --- armhf ---
    guarded("armhf", ("hello_armhf_win",), "D.3 Lv7 win", lambda: _want(
        readme, problems,
        r"offset 264 に `win`（`(0x[0-9a-f]+)`）",
        (hex(symbol("hello_armhf_win", "win")),),
        "D.3 Lv7 win",
    ))
    guarded("armhf", ("hello_armhf",), "D.3 bx sp", lambda: _want(
        readme, problems,
        r"`bx sp` ガジェット（`-no-pie` で `(0x[0-9a-f]+)`",
        (f"0x{symbol('hello_armhf', 'armhf_jump_sp'):08x}",),
        "D.3 bx sp (armhf_jump_sp)",
    ))
    guarded("armhf", ("hello_armhf_fmt_lazy",), "D.3 Lv15 printf@got", lambda: _want(
        readme, problems,
        r"`printf@got`（`(0x[0-9a-f]+)`）に `system` を `%hn` 2回で書く",
        (hex(reloc_offset("hello_armhf_fmt_lazy", "printf")),),
        "D.3 Lv15 printf@got",
    ))
    guarded("armhf", ("hello_armhf_pivot",), "D.3 Lv21 .rel.plt/.bss/.plt", lambda: _want(
        readme, problems,
        r"`\.rel\.plt`\((0x[0-9a-f]+)\) と `\.bss`\((0x[0-9a-f]+)\) が約130KB 離れ[\s\S]*?`plt0`（`hello_armhf_pivot` の `\.plt` = `(0x[0-9a-f]+)`）",
        (
            hex(section_addr("hello_armhf_pivot", ".rel.plt")),
            hex(section_addr("hello_armhf_pivot", ".bss")),
            hex(section_addr("hello_armhf_pivot", ".plt")),
        ),
        "D.3 Lv21 .rel.plt/.bss/.plt",
    ))

    # 5.26 ret2dlresolve の sym_index は .bss の位置で決まる実行時の値なので、
    # ここでは「記述がある」ことだけ見る。
    if target_arch in (None, "aarch64") and not re.search(r"sym_index=\d+ F=0x[0-9a-f]+", readme):
        problems.append("5.26 sym_index の記述が無い")
    return groups, skipped, problems


def main() -> int:
    """README の実測値をビルド済みバイナリと照合して終了コードを返す。"""
    ap = argparse.ArgumentParser(description="README の実測値をバイナリと照合する")
    ap.add_argument("--readme", default=None, help="照合するドキュメント（既定: README.md + docs/*.md）")
    ap.add_argument("--arch", choices=("aarch64", "x64", "armhf"), default=None,
                    help="指定アーキのみを対象にし、そのアーキの未ビルドはエラーにする")
    ap.add_argument("--require-all", action="store_true",
                    help="未ビルドによるスキップを許さず、1 件でもスキップがあれば exit 1 にする")
    args = ap.parse_args()

    readme = Path(args.readme).read_text(encoding="utf-8") if args.readme else read_all_docs(ROOT)
    groups, skipped, problems = _collect_facts(readme, target_arch=args.arch)

    for s in skipped:
        print(f"スキップ: {s}")

    if (args.require_all or args.arch is not None) and skipped:
        for s in skipped:
            problems.append(f"必須バイナリが未ビルドのため照合不能: {s}")

    if problems:
        print("README の数値がバイナリと合わない:", file=sys.stderr)
        for p in problems:
            print("  - " + p, file=sys.stderr)
        return 1

    if groups and len(skipped) == groups:
        # 未ビルド（lint はビルド前に走る）。verify*.sh / make facts はビルド直後に
        # --arch / --require-all 付きで呼ぶので、CI と手元の verify では必ず照合される。
        print("未ビルドなので README の数値照合はスキップ（make aarch64 x64 armhf 後に make facts で全照合）")
        return 0

    print("README のビルド依存値: すべてバイナリと一致")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
