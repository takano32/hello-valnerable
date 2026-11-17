#!/usr/bin/python3
"""3アーキの qemu ヘルパが同じ入口を持っているか。

x64qemu には `spawn` / `argv` / `libc_elf` / `libc_base` があるのに、aarch64qemu には
`process` しか無い——という非対称があった。段階を書く側から見ると「アーキによって
呼び方が変わる」ことになり、片方だけ直す事故の温床になる。ここで名前の集合を見張る。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

HELPERS = ("aarch64qemu", "x64qemu", "armhfqemu")
# 3アーキとも持っているべき入口（`process` は aarch64 / armhf、x64 は `spawn` 経由）
COMMON = ("binary", "spawn", "argv", "libc_elf", "libc_base", "guest_base", "read_guest", "read_guest_when")


@pytest.mark.parametrize("mod", HELPERS)
def test_helper_exposes_common_api(mod: str) -> None:
    m = pytest.importorskip(mod)
    missing = [n for n in COMMON if not hasattr(m, n)]
    assert not missing, f"{mod} に無い入口: {missing}"


def test_spawn_defaults_to_aslr_off() -> None:
    """段階の再現性を優先して既定は ASLR オフ（ASLR を見る段階だけ明示する）。

    armhf は `no_aslr` を取らない。qemu-arm はゲストの ASLR を実装しておらず、
    指定しても意味がないため（ゲストのスタックは実行のたびに同じ位置になる）。
    """
    import inspect

    import aarch64qemu
    import x64qemu

    for m in (aarch64qemu, x64qemu):
        sig = inspect.signature(m.spawn)
        assert sig.parameters["no_aslr"].default is True, m.__name__
