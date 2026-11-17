"""armhf（32bit ARM）の段階。`levels_aarch64/` と同じ形・同じ名前の規則。

- 段階のキーは表示名（`"Lv1"` …）
- 実装は `lvNN_<slug>.py` の1段階1モジュール
- 共通部分は `common.py`、台帳は `registry.py`、CLI は `exploit_armhf.py`

aarch64 との違いは ISA だけではない。x29/x30 が無く、戻り先は `lr` と
`pop {…, pc}` で扱う。フレームの形が違うので、シェルコードもガジェットも別物になる。
"""
import importlib

from .registry import LEVELS, ORDER


def normalize(level) -> str:
    """`1` / `"1"` / `"Lv1"` / `"lv1"` を表示名に揃える（pwntools が全大文字 argv を食う対策込み）。"""
    if isinstance(level, int):
        return f"Lv{level}"
    s = str(level).strip()
    if s.isdigit():
        return f"Lv{s}"
    if s in LEVELS:
        return s
    for key in LEVELS:
        if key.lower() == s.lower():
            return key
    return s


def load(level):
    key = normalize(level)
    if key not in LEVELS:
        raise KeyError(f"未知の段階: {level}（--list で一覧）")
    return importlib.import_module(f"{__name__}.{LEVELS[key]['mod']}")


def marker(level):
    return LEVELS[normalize(level)]["marker"]


def run_level(level) -> bool:
    # 走らせる直前にグローバルの context をこのアーキに固定する（import 順に依らない。T432）
    from .common import use_arch

    use_arch()
    return load(level).run()


__all__ = ["LEVELS", "ORDER", "normalize", "load", "marker", "run_level"]
