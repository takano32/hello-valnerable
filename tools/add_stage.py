#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""段階追加の雛形生成と、台帳・Makefile・verify・README 間の整合検査（T405〜T409）。

使い方:
  python3 tools/add_stage.py --check
  python3 tools/add_stage.py --num 24 --slug example_bug --binary hello_example --desc "説明"
  python3 tools/add_stage.py --num 24 --slug example_bug --binary hello_example --desc "説明" --write
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = ROOT / "tools"
for _p in (str(ROOT), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from doc_files import read_all_docs  # noqa: E402
from lessons import LESSONS  # noqa: E402
from levels_aarch64 import LEVELS as AARCH64_LEVELS, ORDER as AARCH64_ORDER  # noqa: E402
from levels_armhf import LEVELS as ARMHF_LEVELS, ORDER as ARMHF_ORDER  # noqa: E402
from levels_x64 import LEVELS as X64_LEVELS, ORDER as X64_ORDER  # noqa: E402


def _parse_makefile(makefile_path: Path) -> tuple[dict[str, str], set[str]]:
    """Makefile の変数定義とターゲット一覧を展開付きで取り出す。"""
    raw_lines = makefile_path.read_text(encoding="utf-8").splitlines()
    joined: list[str] = []
    buf = ""
    for line in raw_lines:
        if line.endswith("\\"):
            buf += line[:-1] + " "
        else:
            joined.append(buf + line)
            buf = ""
    if buf:
        joined.append(buf)

    vars_raw: dict[str, str] = {}
    targets_raw: list[str] = []
    for line in joined:
        if line.startswith(("\t", "#")) or not line.strip():
            continue
        m_var = re.match(r"^([A-Za-z0-9_]+)\s*(?:\?=|:=|=)\s*(.*)$", line)
        if m_var:
            vars_raw[m_var.group(1)] = m_var.group(2).strip()
            continue
        m_tgt = re.match(r"^([^:=\s][^:]*?)\s*:(?!=)", line)
        if m_tgt:
            targets_raw.extend(m_tgt.group(1).split())

    def expand(val: str, seen: frozenset[str] = frozenset()) -> str:
        def repl(m: re.Match[str]) -> str:
            name = m.group(1)
            if name in seen or name not in vars_raw:
                return m.group(0)
            return expand(vars_raw[name], seen | {name})

        prev = None
        cur = val
        while prev != cur:
            prev = cur
            cur = re.sub(r"\$\(([A-Za-z0-9_]+)\)", repl, cur)
        return cur

    vars_exp = {k: expand(v) for k, v in vars_raw.items()}
    targets_exp = {expand(t) for t in targets_raw}
    return vars_exp, targets_exp


def _check_arch_bins(
    errors: list[str],
    arch: str,
    levels: dict,
    declared_bins: set[str],
    build_targets: set[str],
    gitignore: set[str],
    rule_kind: str,
) -> None:
    """1 アーキ分の registry バイナリ一覧・Makefile 規則・.gitignore の突合。"""
    for lv, entry in levels.items():
        b = entry["binary"]
        if b not in declared_bins:
            errors.append(f"Makefile の {arch} 一覧に {lv} の {b} が無い")
        if b not in build_targets:
            errors.append(f"Makefile に {arch} {lv} の {rule_kind} `{b}` が無い")
        if b not in gitignore:
            errors.append(f".gitignore に `{b}` が無い")


def check_registry_vs_makefile_and_gitignore(root: Path = ROOT) -> list[str]:
    """T407: registry のバイナリが Makefile のビルド一覧・レシピ・.gitignore に揃っているか。"""
    errors: list[str] = []
    vars_exp, targets = _parse_makefile(root / "Makefile")
    aarch64_bins = set(vars_exp.get("AARCH64_BINS", "").split())
    x64_bins = set(vars_exp.get("X64BINS", "").split())
    armhf_bins = set(vars_exp.get("ARMHF_BINS", "").split())
    x64_buildable = set(vars_exp.get("VARIANTS", "").split()) | set(vars_exp.get("TARGET", "").split())

    gitignore = {
        line.strip().lstrip("/")
        for line in (root / ".gitignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }

    _check_arch_bins(errors, "aarch64", AARCH64_LEVELS, aarch64_bins, targets, gitignore, "ビルドルール")
    _check_arch_bins(errors, "x64", X64_LEVELS, x64_bins, x64_buildable, gitignore, "VARIANTS/TARGET")
    _check_arch_bins(errors, "armhf", ARMHF_LEVELS, armhf_bins, targets, gitignore, "ビルドルール")
    return errors


def check_readme_5_27_table(root: Path = ROOT) -> list[str]:
    """T405: README / docs §5.27 の対応表に aarch64 全段階とバイナリ名が出ているか。"""
    errors: list[str] = []
    text = read_all_docs(root)
    m = re.search(r"^### 5\.27\. .+?$([\s\S]+?)^### 5\.28\.", text, re.M)
    if not m:
        return ["docs/aarch64.md (README) に `### 5.27.` の節が見つからない"]
    rows: dict[str, str] = {}
    for line in m.group(1).splitlines():
        if not line.startswith("|") or line.startswith(("| x86_64", "| ---", "| 番外 `gets`")):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) >= 3:
            m_lv = re.search(r"\b(Lv\d+)\b", cells[1])
            if m_lv:
                rows[m_lv.group(1)] = cells[2]

    for lv in AARCH64_ORDER:
        if lv not in rows:
            errors.append(f"README §5.27 の対応表に aarch64 `{lv}` の行が無い")
            continue
        want_bin = AARCH64_LEVELS[lv]["binary"]
        if want_bin not in rows[lv]:
            errors.append(f"README §5.27 の `{lv}` バイナリ列に `{want_bin}` が無い（{rows[lv]}）")
    return errors


def check_readme_x64_mapping(root: Path = ROOT) -> list[str]:
    """T406: docs/x64.md (§4) の「レベル N」見出しと §5.27 の x64 段階対応段落が台帳と一致するか。"""
    errors: list[str] = []
    text = read_all_docs(root)
    chapter4_nums = [int(x) for x in re.findall(r"^### レベル (\d+):", text, re.M)]
    m_para = re.search(r"対応は、レベル1〜6 → `Lv1`〜`Lv6`([^\n]+)", text)
    if not m_para:
        return ["docs/aarch64.md (README) に x64「レベル → Lv」対応段落が無い"]
    para = m_para.group(0)
    mapped: dict[int, str] = {i: f"Lv{i}" for i in range(1, 7)}
    for n_s, lv_s in re.findall(r"レベル\s*(\d+)\s*→\s*`(Lv\d+)`", para):
        mapped[int(n_s)] = lv_s

    for n in chapter4_nums:
        if n not in mapped:
            errors.append(f"README 第4章の「レベル {n}」が §5.27 の対応段落に無い")
        elif mapped[n] not in X64_LEVELS:
            errors.append(f"README §5.27 の対応段落が指す `{mapped[n]}` が levels_x64 に無い")

    covered_x64 = set(mapped.values())
    for lv in re.findall(r"`(Lv\d+)`", para):
        if lv in X64_LEVELS:
            covered_x64.add(lv)
    missing_x64 = set(X64_ORDER) - covered_x64
    if missing_x64:
        errors.append(f"levels_x64 の段階が §5.27 対応段落で言及されていない: {sorted(missing_x64)}")
    return errors


def check_verify_scripts_and_lessons(root: Path = ROOT) -> list[str]:
    """verify*.sh の実行リストと lessons.py / registry ORDER が一致するか。"""
    errors: list[str] = []
    v_aarch64 = (root / "verify.sh").read_text(encoding="utf-8")
    m_seq = re.search(r"\$\(seq 1 (\d+)\)", v_aarch64)
    if not m_seq or int(m_seq.group(1)) != len(AARCH64_ORDER):
        errors.append(f"verify.sh の seq 上限が aarch64 段階数 ({len(AARCH64_ORDER)}) と不一致")

    v_x64 = (root / "verify_x64.sh").read_text(encoding="utf-8")
    run_x64 = set(re.findall(r'run "(Lv\d+)"', v_x64)) | {"Lv1"}
    if set(X64_ORDER) - run_x64:
        errors.append(f"verify_x64.sh から漏れている段階: {sorted(set(X64_ORDER) - run_x64)}")

    v_armhf = (root / "verify_armhf.sh").read_text(encoding="utf-8")
    m_arm = re.search(r'^LEVELS="([^"]+)"', v_armhf, re.M)
    if not m_arm:
        errors.append("verify_armhf.sh に LEVELS= が見つからない")
    else:
        got_arm = {f"Lv{x}" for x in m_arm.group(1).split()}
        if got_arm != set(ARMHF_ORDER):
            errors.append(f"verify_armhf.sh LEVELS と registry の差: {sorted(set(ARMHF_ORDER) ^ got_arm)}")

    if not LESSONS:
        errors.append("lessons.LESSONS が空")
    return errors


def check_all(root: Path = ROOT) -> list[str]:
    """全整合検査をまとめて実行し、問題行のリストを返す（空なら正常）。"""
    return (
        check_registry_vs_makefile_and_gitignore(root)
        + check_readme_5_27_table(root)
        + check_readme_x64_mapping(root)
        + check_verify_scripts_and_lessons(root)
    )


def _bin_name(base_binary: str, arch: str) -> str:
    if arch == "x64":
        return base_binary
    stem = base_binary.removeprefix("hello_")
    return f"hello_{arch}_{stem}" if not base_binary.startswith(f"hello_{arch}_") else base_binary


def _module_stub(arch: str, num: int, bin_name: str, desc: str) -> str:
    extra = 'from pwn import ELF\n\n' if arch != "aarch64" else ""
    return (
        f'"""{desc}（Lv{num}）。"""\n'
        f"from .common import *\n"
        f"{extra}"
        f"from . import marker as stage_marker\n"
        f"from .registry import LEVELS\n\n\n"
        f"def run() -> bool:\n"
        f'    e = LEVELS["Lv{num}"]\n'
        f'    elf = ELF(binary("{bin_name}"), checksec=False)\n'
        f"    _ = elf\n"
        f'    io = spawn("{bin_name}", no_aslr=not e["aslr"]) if "no_aslr" in getattr(spawn, "__code__", object()).co_varnames else spawn("{bin_name}")\n'
        f"    try:\n"
        f"        # TODO: 攻撃ペイロードと自己検証を実装する（偽陽性を避けること）\n"
        f"        ok = False\n"
        f"    finally:\n"
        f"        io.close()\n"
        f"    if ok:\n"
        f"        print(stage_marker({num}))\n"
        f"    return ok\n"
    )


def render_checklist(num: int, slug: str, base_binary: str, desc: str, arches: list[str]) -> str:
    """段階追加に必要な各ファイルの編集スニペットを出力する。"""
    lines = [f"== Lv{num} (`{slug}`) 追加用スニペット（T409） =="]
    for arch in arches:
        b = _bin_name(base_binary, arch)
        marker = f"PWNED_{arch.upper()}_LV{num}"
        lines.append(
            f"\n[levels_{arch}/registry.py] & ORDER:\n"
            f'    "Lv{num}": {{\n'
            f'        "mod": "lv{num:02d}_{slug}", "binary": "{b}", "aslr": True,\n'
            f'        "expect": {{"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"}},\n'
            f'        "marker": "{marker}", "desc": "{desc}",\n'
            f"    }},"
        )
    row = ", ".join(f'"{a}": "Lv{num}"' for a in arches)
    lines.append(f'\n[lessons.py] LESSONS に追記:\n    ("{desc}", {{{row}}}),')
    lines.append(
        "\n[Makefile / .gitignore / verify*.sh / README.md / tests]:\n"
        f"  - .gitignore: /{base_binary}, /hello_aarch64_{base_binary.removeprefix('hello_')}, "
        f"/hello_armhf_{base_binary.removeprefix('hello_')}\n"
        "  - Makefile: バイナリ変数・ビルドルール・AARCH64_BINS / X64BINS / ARMHF_BINS / VARIANTS\n"
        "  - verify.sh (seq) / verify_x64.sh (run) / verify_armhf.sh (LEVELS)\n"
        "  - ドキュメント: README.md (はしご・6章3アーキ表)・docs/x64.md (第4章)・docs/aarch64.md (第5章・5.27表)・docs/appendix.md (付録B)・docs/cross_qemu.md (付録D.3)\n"
        "  - tests/test_levels_wiring.py / test_levels_x64_wiring.py / test_levels_armhf_wiring.py / test_armhf_table.py\n"
        "  - 編集後に `python3 tools/add_stage.py --check` で漏れを確認すること"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="段階の雛形生成と整合チェック")
    ap.add_argument("--check", action="store_true", help="台帳・Makefile・verify・README の整合を検査する")
    ap.add_argument("--num", type=int, help="段階番号（例: 24）")
    ap.add_argument("--slug", help="モジュール識別子（例: example_bug → lv24_example_bug.py）")
    ap.add_argument("--binary", help="基準バイナリ名（例: hello_example）")
    ap.add_argument("--desc", default="", help="段階の1行説明")
    ap.add_argument("--arch", choices=("all", "aarch64", "x64", "armhf"), default="all")
    ap.add_argument("--write", action="store_true", help="levels_<arch>/lvNN_<slug>.py 雛形を作成する（既存は上書きしない）")
    args = ap.parse_args(argv)

    if args.check:
        issues = check_all()
        if issues:
            for item in issues:
                print(f"ERROR: {item}", file=sys.stderr)
            return 1
        print("OK: 台帳・Makefile・.gitignore・verify・README の段階一覧はすべて一致")
        return 0

    if args.num is None or not args.slug or not args.binary:
        ap.error("--check または --num / --slug / --binary を指定すること")

    arches = ["aarch64", "x64", "armhf"] if args.arch == "all" else [args.arch]
    desc = args.desc or args.slug
    print(render_checklist(args.num, args.slug, args.binary, desc, arches))

    if args.write:
        for arch in arches:
            target = ROOT / f"levels_{arch}" / f"lv{args.num:02d}_{args.slug}.py"
            if target.exists():
                print(f"SKIP (既存): {target}", file=sys.stderr)
                continue
            target.write_text(_module_stub(arch, args.num, _bin_name(args.binary, arch), desc), encoding="utf-8")
            print(f"WROTE: {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
