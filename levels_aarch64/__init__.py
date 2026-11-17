"""aarch64 の段階（`levels_x64/` と同じ形・同じ名前の規則）。

- 段階のキーは表示名（`"Lv1"` … `"Lv21"`）
- 実装は `lvNN_<slug>.py` の1段階1モジュール
- 共通部分は `common.py`、台帳は `registry.py`、CLI は `exploit_aarch64.py`
"""
import importlib

from .registry import LEVELS, ORDER  # noqa: F401  （ORDER は再輸出）


def normalize(level) -> str:
    """`12` / `"12"` / `"Lv12"` / `"lv12"` を表示名に揃える。

    大文字小文字も吸収するのは、pwntools が **全大文字の argv を pwnlib の設定として
    食う**（`pwnlib.args` が `SROP` を sys.argv から取り除く）ため、シェルからは
    `--level=srop` と小文字で渡したくなるから。CLI 側は `--level=` の形で渡す。
    """
    if isinstance(level, int):
        return f"Lv{level}"
    s = str(level).strip()
    if s.isdigit():
        return f"Lv{s}"
    if s in LEVELS:
        return s
    for key in LEVELS:                      # 大文字小文字を無視して寄せる
        if key.lower() == s.lower():
            return key
    return s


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
    # 走らせる直前にグローバルの context をこのアーキに固定する（import 順に依らない。T432）
    from .common import use_arch

    use_arch()
    return load(level).run()


__all__ = ["LEVELS", "ORDER", "normalize", "load", "marker", "run_level"]
