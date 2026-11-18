"""段階の判定文字列は台帳（`registry.py`）から引く（T4 / T7 の再発防止）。

以前はモジュールが `"PWNED_AARCH64_LV5" in out` のように台帳と同じ文字列を直書きしていて、
台帳だけ・モジュールだけを直すと**静かにずれる**（verify は台帳を見るので、モジュール側が
古いままだと「攻撃は成功しているのに FAIL」になり、逆に台帳が緩いと偽陽性になる）。

例外は3つだけ:

- シェルコード/asm の中の文字列（Python から台帳を参照できない。`lv17_mprotect.py` の `.ascii`）
- C 側（題材の `win()` など）が出す文字列。これは「段階の marker」ではなく攻撃の証拠
- `uid=` のような短い文字列と、日本語の説明文（段階固有の目印ではない）
"""

import ast
import re
from pathlib import Path

import levels_aarch64
import levels_armhf
import levels_x64

ROOT = Path(__file__).resolve().parents[1]

# (パッケージ, ファイル名, 文字列) の許可リスト。理由: シェルコード（.ascii）や /bin/sh の echo 引数は台帳から作れない。
ALLOWED = {
    ("levels_aarch64", "lv17_mprotect.py", "PWNED_MPROTECT_AARCH64"),
    ("levels_x64", "lv17_mprotect.py", "PWNED_MPROTECT_X64"),
    ("levels_aarch64", "lv03_nx.py", "PWNED_STACK_AARCH64"),
    ("levels_x64", "lv01_shellcode.py", "PWNED_BY_HELLO_EXPLOIT"),
}

# C 側（題材の win() など）が出す証拠文字列とソースファイルの結びつき（T68）。
C_EVIDENCE = {
    ("levels_x64", "lv12_fmt_write.py", "PWNED_X64_LV12"): "hello_fmt_write.c",
    ("levels_x64", "lv07_ret2win.py", "PWNED_RET2WIN"): "hello_win.c",
    ("levels_x64", "lv18_pie_partial.py", "PWNED_PIE_X64"): "hello_pie.c",
    ("levels_armhf", "lv04_default_defenses.py", "PWNED_ARMHF_LV4"): "hello_armhf_prot.c",
}


def _level_files(name: str):
    """指定パッケージ配下の段階モジュール一覧を返す。"""
    return [
        p for p in sorted((ROOT / name).glob("*.py"))
        if p.name not in ("__init__.py", "registry.py")
    ]


def _markers(package) -> dict:
    """台帳の 8 文字以上の ASCII marker をキーにした逆引き辞書を返す。"""
    return {
        v["marker"]: k
        for k, v in package.LEVELS.items()
        if v.get("marker") and len(v["marker"]) >= 8 and v["marker"].isascii()
    }


def _docstring_lines(src: str) -> set:
    """モジュール/関数の docstring 行（説明文の中の言及は対象外）。"""
    lines = set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = getattr(node, "body", None)
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
               and isinstance(body[0].value.value, str):
                c = body[0].value
                lines.update(range(c.lineno, (c.end_lineno or c.lineno) + 1))
    return lines


def test_modules_do_not_hardcode_registry_markers():
    """段階モジュールが許可外の台帳 marker 文字列を直書きしていないこと。"""
    bad = []
    for package in (levels_aarch64, levels_x64, levels_armhf):
        name = package.__name__
        markers = _markers(package)
        for path in _level_files(name):
            src = path.read_text()
            doc = _docstring_lines(src)
            for lineno, line in enumerate(src.splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith("#") or lineno in doc:   # コメントと docstring は対象外
                    continue
                for marker, key in markers.items():
                    if marker in line and (name, path.name, marker) not in ALLOWED:
                        bad.append(f"{name}/{path.name}:{lineno}（{key} の {marker}）: {stripped[:70]}")
    assert not bad, "台帳の marker を直書きしている（stage_marker() を使う）: " + " / ".join(bad)


def test_no_orphan_pwned_strings_and_c_evidence_matches_sources():
    """台帳にも C ソースにも無い野良の `PWNED_*` 文字列を残さない（T68 / T69）。"""
    # まず、C 証拠文字列テーブルの各項目が実際の C ソースに存在することを固定する（T68）。
    missing_in_c = []
    for (pkg, mod, token), c_name in C_EVIDENCE.items():
        c_src = (ROOT / c_name).read_text(encoding="utf-8")
        if token not in c_src:
            missing_in_c.append(f"{pkg}/{mod} が参照する {token!r} が {c_name} に無い")
    assert not missing_in_c, "C ソースの証拠文字列と Python モジュールがずれている: " + " / ".join(missing_in_c)

    # x64 Lv4 も hello.c / __stack_chk_fail の挙動と結合しているため基本出力文字列を確認。
    lv4_src = (ROOT / "levels_x64" / "lv04_default_prot.py").read_text(encoding="utf-8")
    assert "BIN = \"hello\"" in lv4_src and (ROOT / "hello.c").exists()

    # 次に levels_*/*.py 内のコードにある PWNED_* 文字列が、許可表か C_EVIDENCE に属することを検証（T69）。
    orphan = []
    for package in (levels_aarch64, levels_x64, levels_armhf):
        name = package.__name__
        registry_markers = {v["marker"] for v in package.LEVELS.values() if v.get("marker")}
        for path in _level_files(name):
            src = path.read_text(encoding="utf-8")
            doc = _docstring_lines(src)
            for lineno, line in enumerate(src.splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith("#") or lineno in doc:
                    continue
                for token in re.findall(r"PWNED_[A-Z0-9_]+", line):
                    key = (name, path.name, token)
                    if token in registry_markers:
                        continue
                    if key in ALLOWED or key in C_EVIDENCE:
                        continue
                    orphan.append(f"{name}/{path.name}:{lineno} ({token})")
    assert not orphan, "台帳にも C 証拠表にも無い PWNED_* 文字列が残っている: " + " / ".join(orphan)
