#!/usr/bin/python3
"""既存の段階モジュール（完全解法）から、学習者向けの穴埋め演習スケルトンを生成する（T152）。

使い方:
  python3 tools/make_exercise.py --arch aarch64 --level Lv11
  python3 tools/make_exercise.py --arch x64 --level Lv5 --output /tmp/lv05_exercise.py

68 個の段階ファイルを二重管理して陳腐化させる代わりに、唯一の正である `levels_<arch>/lv*.py`
から AST / 行単位の変換で「ペイロード・ROP チェーン組み立て箇所」を `TODO(exercise)` に
置き換えた演習用コードを生成する。
"""

from __future__ import annotations

import argparse
import importlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

ARCH_PKGS = {
    "aarch64": "levels_aarch64",
    "x64": "levels_x64",
    "armhf": "levels_armhf",
}

_TARGET_LHS = re.compile(
    r"^(\s*)(payload|chain|stage1|stage2|manual_chain|spec)\s*=\s*(.+)$"
)


def make_exercise_source(src: str, arch: str, level: str) -> str:
    """解法ソース文字列から主要なペイロード構築代入を `TODO(exercise)` に置換して返す。"""
    lines = src.splitlines()
    out: list[str] = [
        f"# === EXERCISE SKELETON ({arch} {level}) ===",
        "# TODO(exercise) の箇所を自分で埋めて、`exploit_*.py` と同じマーカーが出るか試してください。",
    ]
    skip_continuation = 0
    replaced = 0
    for i, line in enumerate(lines):
        if skip_continuation > 0:
            skip_continuation -= 1
            continue
        m = _TARGET_LHS.match(line)
        if m:
            indent, var_name, rhs = m.groups()
            # 複数行の括弧継続を数えてスキップする
            balance = rhs.count("(") - rhs.count(")")
            j = i + 1
            while balance > 0 and j < len(lines):
                balance += lines[j].count("(") - lines[j].count(")")
                skip_continuation += 1
                j += 1
            out.append(f"{indent}# TODO(exercise): `{var_name}` を組み立てる（ヒント: 元の式は `{rhs[:28]}...`）")
            out.append(f"{indent}{var_name} = b\"\"  # <-- ここを書き換える")
            replaced += 1
        else:
            out.append(line)
    if replaced == 0:
        out.append("# Note: この段階は観測・対照中心のため、パラメータを変えて挙動を比較してください。")
    return "\n".join(out) + "\n"


def resolve_stage_file(arch: str, level: str) -> tuple[str, Path]:
    """`(正規化後段階名, モジュールファイルパス)` を返す。"""
    pkg_name = ARCH_PKGS[arch]
    pkg = importlib.import_module(pkg_name)
    norm = pkg.normalize(level)
    if norm not in pkg.LEVELS:
        raise KeyError(f"未知の段階: {arch} {level}")
    mod_name = pkg.LEVELS[norm]["mod"]
    return norm, ROOT / pkg_name / f"{mod_name}.py"


def main(argv: list[str] | None = None) -> int:
    """指定アーキ・段階の穴埋め演習スケルトンを標準出力またはファイルへ出力する。"""
    ap = argparse.ArgumentParser(description="段階モジュールから穴埋め演習スケルトンを生成する")
    ap.add_argument("--arch", choices=tuple(ARCH_PKGS), default="aarch64")
    ap.add_argument("--level", required=True, help="段階（例: Lv11 / 11）")
    ap.add_argument("--output", default=None, help="書き出し先ファイルパス（省略時は標準出力）")
    args = ap.parse_args(argv)

    try:
        norm, path = resolve_stage_file(args.arch, args.level)
    except KeyError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    skeleton = make_exercise_source(path.read_text(encoding="utf-8"), args.arch, norm)
    if args.output:
        out_path = Path(args.output)
        out_path.write_text(skeleton, encoding="utf-8")
        print(f"演習スケルトンを生成しました: {out_path} ({args.arch} {norm})")
    else:
        sys.stdout.write(skeleton)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
