"""README の出力例が「今のマーカー名」を使っているかを見張る。

マーカーは段階ごとに固有（`tests/test_markers_unique.py`）だが、README の出力例は
古い短い名前のまま残りやすい。実測で踏んだ形:

- `PWNED_AARCH64` と書いてあるが、いまの Lv1/Lv5/Lv6 は `PWNED_AARCH64_LV1` など
- `PWNED_ROP_AARCH64` が Lv11 / Lv14 / Lv16 の3段階で同じ字面になっていた（T322）
- x64 の Lv14（SROP）の例が Lv17 の `PWNED_MPROTECT_X64` になっていた（T324）

ここでは「README に出てくる識別子が、実在するマーカーの**厳密な接頭辞**になっている」
場合を失敗にする（= 古い短い名前が残っている）。
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

README = ROOT / "README.md"

# 「短い名前でも正しい」もの（汎用の語・説明用の飾り・歴史の引用）
ALLOW = {
    "PWNED",                 # 地の文の「PWNED を出す」
    "PWNED_",                # `PWNED_` で始まる、という説明
    "FORTIFY",               # 機能名（マーカーではない）
    "PWNED_BY_HELLO_EXPLOIT", "PWNED_WITH_ASLR_ON", "PWNED_RET2WIN",
    "PWNED_RET2WIN_AARCH64", "PWNED_STACK_AARCH64", "PWNED_MPROTECT_AARCH64",
    "PWNED_STATIC_AARCH64", "PWNED_PIE_AARCH64", "PWNED_READ_NOFMT",
    "PWNED_LIBC_AARCH64", "PWNED_ROP_AARCH64",   # 失敗集（当時の名前の引用）
}


def _markers():
    """3 アーキすべての registry から非空 marker を集める。"""
    from levels_aarch64 import LEVELS as A
    from levels_armhf import LEVELS as H
    from levels_x64 import LEVELS as X

    return {v["marker"] for v in list(A.values()) + list(X.values()) + list(H.values())
            if v.get("marker")}


def _tokens(text):
    """本文中の 5 文字以上の大文字スネークケース識別子を抽出する。"""
    return set(re.findall(r"\b[A-Z][A-Z0-9_]{4,}\b", text))


def test_markers_are_collectable():
    """3 アーキ合計 60 件以上のマーカーを収集できること。"""
    assert len(_markers()) >= 60, "マーカーを集められていない"


def test_readme_does_not_use_stale_short_markers():
    """README 本文に既存 marker の短縮版（旧名残骸）が残っていないこと。"""
    real = _markers()
    stale = []
    for tok in sorted(_tokens(README.read_text(encoding="utf-8"))):
        if tok in real or tok in ALLOW:
            continue
        if any(m.startswith(tok) and m != tok for m in real):
            longer = sorted(m for m in real if m.startswith(tok))
            stale.append(f"{tok} → {longer[:3]}{' …' if len(longer) > 3 else ''}")
    assert not stale, "README に古い（短い）マーカー名が残っている:\n  " + "\n  ".join(stale)


def _source_strings():
    """題材やスクリプトのソースに出てくる文字列（README が引用してよい名前）。

    段階のマーカーとは別に、題材の `win()` が `puts("PWNED_X64_LV12")` のように
    独自の文字列を出すことがある（Lv12 はこれ）。README がそれを引用するのは正しい。
    """
    names = set()
    for pat in ("*.c", "*.S", "*/*.py", "*.py"):
        for f in ROOT.glob(pat):
            try:
                text = f.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            names |= set(re.findall(r"\b[A-Z][A-Z0-9_]{4,}\b", text))
    return names


def test_every_readme_stage_sample_uses_a_real_marker():
    """`..._LV<n>` の形の識別子は、実在するマーカーか、ソースに出てくる名前であること。"""
    real = _markers() | _source_strings()
    lv_like = [t for t in _tokens(README.read_text(encoding="utf-8"))
               if re.search(r"_LV\d+$", t)]
    unknown = sorted(t for t in lv_like if t not in real)
    assert not unknown, f"実在しない段階マーカー: {unknown}"