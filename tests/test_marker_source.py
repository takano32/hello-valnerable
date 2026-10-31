"""段階の判定文字列は台帳（`registry.py`）から引く（T.4 の再発防止）。

以前はモジュールが `"PWNED_AARCH64_LV5" in out` のように台帳と同じ文字列を直書きしていて、
台帳だけ・モジュールだけを直すと**静かにずれる**（verify は台帳を見るので、モジュール側が
古いままだと「攻撃は成功しているのに FAIL」になる）。

例外は2つだけ:

- シェルコード/asm の中の文字列（Python から台帳を参照できない。`lv17_mprotect.py` の `.ascii`）
- `uid=` のような短い文字列（シェルの標準出力そのもので、段階固有の目印ではない）
"""

from pathlib import Path

from levels_aarch64 import LEVELS

PACKAGE = Path(__file__).resolve().parents[1] / "levels_aarch64"

# (ファイル名, 文字列) の許可リスト。理由: シェルコード（.ascii）の中は台帳から作れない。
ALLOWED = {
    ("lv17_mprotect.py", "PWNED_MPROTECT_AARCH64"),
}


def test_modules_do_not_hardcode_registry_markers():
    markers = {
        v["marker"]: k
        for k, v in LEVELS.items()
        if v.get("marker") and len(v["marker"]) >= 8
    }
    bad = []
    for path in sorted(PACKAGE.glob("lv*.py")):
        for lineno, line in enumerate(path.read_text().splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#"):           # 説明コメントは対象外
                continue
            for marker, key in markers.items():
                if marker in line and (path.name, marker) not in ALLOWED:
                    bad.append(f"{path.name}:{lineno}（{key} の {marker}）: {stripped[:70]}")
    assert not bad, "台帳の marker を直書きしている（stage_marker() を使う）: " + " / ".join(bad)
