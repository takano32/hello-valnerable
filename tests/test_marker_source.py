"""段階の判定文字列は台帳（`registry.py`）から引く（T.4 / T.7 の再発防止）。

以前はモジュールが `"PWNED_AARCH64_LV5" in out` のように台帳と同じ文字列を直書きしていて、
台帳だけ・モジュールだけを直すと**静かにずれる**（verify は台帳を見るので、モジュール側が
古いままだと「攻撃は成功しているのに FAIL」になり、逆に台帳が緩いと偽陽性になる）。

例外は3つだけ:

- シェルコード/asm の中の文字列（Python から台帳を参照できない。`lv17_mprotect.py` の `.ascii`）
- C 側（題材の `win()` など）が出す文字列。これは「段階の marker」ではなく攻撃の証拠
- `uid=` のような短い文字列と、日本語の説明文（段階固有の目印ではない）
"""

import ast
from pathlib import Path

import levels_aarch64
import levels_armhf
import levels_x64

ROOT = Path(__file__).resolve().parents[1]

# (パッケージ, ファイル名, 文字列) の許可リスト。理由: シェルコード（.ascii）の中は台帳から作れない。
ALLOWED = {
    ("levels_aarch64", "lv17_mprotect.py", "PWNED_MPROTECT_AARCH64"),
    ("levels_x64", "lv17_mprotect.py", "PWNED_MPROTECT_X64"),
}


def _markers(package) -> dict:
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
    bad = []
    for package in (levels_aarch64, levels_x64, levels_armhf):
        name = package.__name__
        markers = _markers(package)
        for path in sorted((ROOT / name).glob("lv*.py")):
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
