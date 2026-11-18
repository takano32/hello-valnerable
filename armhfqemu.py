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

from pwn import ELF, process as _process

from qemu_common import (
    find_libc,
    find_qemu,
    find_sysroot,
    proc_maps_base,
    read_guest,  # noqa: F401
    read_guest_when,  # noqa: F401
    validate_binary_name,
)

QEMU = find_qemu(("qemu-arm", "qemu-arm-static"), "HELLO_QEMU_ARMHF")
_LIBC_CANDIDATES = (
    "/usr/arm-linux-gnueabihf/lib/libc.so.6",
    "/usr/lib/arm-linux-gnueabihf/libc.so.6",
    "/lib/arm-linux-gnueabihf/libc.so.6",
)

# HELLO_LIBC / HELLO_ARMHF_LIB で別ディストロや別配置を差し替え可能にする（T142 / T149 / T264）。
LIBC_PATH = find_libc(_LIBC_CANDIDATES)
LIB = find_sysroot(("/usr/arm-linux-gnueabihf",), "HELLO_ARMHF_LIB", LIBC_PATH)
ROOT = os.path.dirname(os.path.abspath(__file__))


def binary(name: str) -> str:
    """リポジトリ直下にビルドされる armhf バイナリのパス。"""
    return validate_binary_name(ROOT, name)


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


def guest_base(name: str, pid: int, tries: int = 50):
    """`/proc/<pid>/maps` から、ゲストの題材が載っている先頭アドレスを取る。

    qemu-arm はゲストのバイナリを自分の maps にファイル名付きで写す。PIE のベースは
    環境によって動くので（実測では 0x10000）、焼き込まずにここで読む。
    """
    return proc_maps_base(pid, os.path.realpath(binary(name)), mode="realpath", tries=tries, interval=0.1)


def libc_base(pid: int, tries: int = 50):
    """`/proc/<pid>/maps` からゲスト libc のベースを取る。

    qemu-arm はゲストのライブラリを自分の maps に写すので、ホストの libc ではなく
    cross の libc がそのまま見える。プロセスが立ち上がった直後は maps がまだ
    揃っていないことがあるので、少し待つ。
    """
    return proc_maps_base(pid, os.path.basename(LIBC_PATH), mode="basename", tries=tries, interval=0.02)
