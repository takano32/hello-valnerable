"""x64 の段階（`levels_aarch64/` と同じ形・同じ名前の規則）。

- 段階のキーは表示名（`"Lv1"`, `"Lv1b"`, `"SROP"`, `"Lv15"` …）
- 実装は `lvNN_<slug>.py`（番号の無い段階は `srop_sigreturn.py`）の1段階1モジュール
- 共通部分は `common.py`、台帳は `registry.py`、CLI は `exploit_x64.py`
"""
import importlib

from .registry import LEVELS, ORDER


def normalize(level) -> str:
    """12 / "12" / "Lv12" を "Lv12" に揃える（CLI と verify_x64.sh の両方から来る）。"""
    if isinstance(level, int):
        return f"Lv{level}"
    level = str(level).strip()
    if level.isdigit():
        return f"Lv{level}"
    return level


def load(level):
    """段階 -> モジュール（遅延 import）。"""
    key = normalize(level)
    if key not in LEVELS:
        raise KeyError(f"未知の段階: {level}（--list で一覧）")
    return importlib.import_module(f"{__name__}.{LEVELS[key]['mod']}")


def marker(level):
    return LEVELS[normalize(level)]["marker"]


def run_level(level) -> bool:
    """1段階を実行して成否を返す。"""
    return load(level).run()


__all__ = ["LEVELS", "ORDER", "normalize", "load", "marker", "run_level"]
