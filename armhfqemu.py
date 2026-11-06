#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""armhf（32bit ARM・hard-float）を qemu-arm 越しに起動するラッパ。

この箱の CPU は AArch32 を実行できないので、armhf はネイティブでは動かない
（`./hello_armhf` は `cannot execute: required file not found` = rc 127）。
必ず `qemu-arm -L /usr/arm-linux-gnueabihf` を前置する。

**env を空にするのが要点。** qemu-user はゲストのスタックを自分で固定の位置に置くが、
その位置は argv/env の文字列の長さで決まる。env を空にすると buf のアドレスが
実行のたびに同じになる（実測: `env -i` で 0x40800c90 が 3/3 同値）。
台帳やシェルコードの埋め込み位置はこの前提に乗っている。
"""
import os

from pwn import context, ELF, process as _process

QEMU = "/usr/bin/qemu-arm"
LIB = "/usr/arm-linux-gnueabihf"
LIBC_PATH = os.path.join(LIB, "lib", "libc.so.6")
ROOT = os.path.dirname(os.path.abspath(__file__))


def binary(name: str) -> str:
    return os.path.join(ROOT, name)


def process(path=None, *args, **kwargs):
    """pwn の process と同じ形。qemu-arm を前置し、env を空にする。"""
    kwargs.setdefault("env", {})
    return _process([QEMU, "-L", LIB, path], *args, **kwargs)


def spawn(name: str, *args, **kwargs):
    return process(binary(name), *args, **kwargs)


def argv(name: str) -> list[str]:
    """起動コマンド列。gdb や timeout から同じ起動にするため。"""
    return [QEMU, "-L", LIB, binary(name)]


def libc_elf():
    """cross の armhf libc。**ホストの libc ではない**ので、オフセットは必ずこちらから。"""
    return ELF(LIBC_PATH, checksec=False)


def libc_base(pid: int, tries: int = 50):
    """`/proc/<pid>/maps` からゲスト libc のベースを取る。

    qemu-arm はゲストのライブラリを自分の maps に写すので、ホストの libc ではなく
    cross の libc がそのまま見える。プロセスが立ち上がった直後は maps がまだ
    揃っていないことがあるので、少し待つ。
    """
    import time

    want = os.path.basename(LIBC_PATH)
    for _ in range(tries):
        try:
            with open(f"/proc/{pid}/maps") as fp:
                for line in fp:
                    parts = line.split()
                    if len(parts) >= 6 and os.path.basename(parts[-1]) == want:
                        return int(parts[0].split("-")[0], 16)
        except FileNotFoundError:
            pass
        time.sleep(0.02)
    raise RuntimeError("libc のベースが取れない（maps を読めていない）")
