#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""aarch64 の題材を、x86_64 ホストでは qemu-user 越しに動かすための小さなヘルパー。

`x64qemu.py` の逆向き。この箱（aarch64）では何も変わらず、CI の `ubuntu-26.04`
（x86_64）で aarch64 の段階を回せるようにするためのもの。

  * aarch64 ホスト      … そのまま実行（今までと同じ）
  * それ以外のホスト    … `qemu-aarch64 -L /usr/aarch64-linux-gnu <path>`

`process()` は pwn のものと同じ名前・同じ引数で受ける（`stdout=PIPE` なども
そのまま通る）。呼び側は import を差し替えるだけで済む。

`aslr=False` を渡されたときだけ `setarch -R` を前置する（qemu 越しでは pwn の
`aslr=` が効かないため）。既定は ASLR ありのまま。
"""
import os
import platform

from pwn import process as _process

AARCH64_ROOT = os.path.dirname(os.path.abspath(__file__))
QEMU = ["qemu-aarch64", "-L", "/usr/aarch64-linux-gnu"]
# HELLO_QEMU=1 を立てると、aarch64 ホストでも qemu 越しに起動する（qemu 経路の手元試験用）。
HOST_IS_AARCH64 = platform.machine() in ("aarch64", "arm64") and not os.environ.get("HELLO_QEMU")

# aarch64 の libc。ホストのディストロと cross の sysroot で置き場所が違う。
_LIBC_CANDIDATES = (
    "/lib/aarch64-linux-gnu/libc.so.6",
    "/usr/lib/aarch64-linux-gnu/libc.so.6",
    "/usr/aarch64-linux-gnu/lib/libc.so.6",
)


def _find_libc() -> str:
    for p in _LIBC_CANDIDATES:
        if os.path.exists(p):
            return p
    return _LIBC_CANDIDATES[-1]


LIBC_PATH = os.environ.get("HELLO_LIBC") or _find_libc()


def binary(name: str) -> str:
    """リポジトリ直下にビルドされる aarch64 バイナリのパス。"""
    return os.path.join(AARCH64_ROOT, name)


def process(path, *args, **kwargs):
    """pwn.process 互換。ホストが aarch64 でなければ qemu 越しに起動する。"""
    if HOST_IS_AARCH64:
        return _process(path, *args, **kwargs)
    want_aslr = kwargs.pop("aslr", True)
    pre = [] if want_aslr else ["setarch", "-R"]
    # コマンド列は argv として **1 つのリストで** 渡す（展開すると argv/shell/executable
    # にばらけて cwd に実行ファイルが入り、NotADirectoryError になる）。
    return _process(pre + QEMU + [path], *args, **kwargs)
