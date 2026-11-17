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
import time

from pwn import ELF, process as _process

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


def spawn(name: str, no_aslr: bool = True, **kwargs):
    """バイナリ名で起動する（x64qemu / armhfqemu と同じ入口）。

    aarch64 は**ホストで直接走る**ので、ASLR の on/off は pwn の `aslr=` に渡せば効く。
    既定を `no_aslr=True` にしているのは x64qemu と揃えるため（段階の再現性を優先し、
    ASLR を見る段階だけ `no_aslr=False` を明示する）。
    """
    return process(binary(name), aslr=not no_aslr, **kwargs)


def argv(name: str, no_aslr: bool = False) -> list[str]:
    """起動コマンド列。pwntools を使わない道具（gdb・timeout）から同じ起動にするため。"""
    path = binary(name)
    if HOST_IS_AARCH64:
        return (["setarch", "-R", path] if no_aslr else [path])
    return (["setarch", "-R"] if no_aslr else []) + QEMU + [path]


def libc_elf():
    """aarch64 の libc（ホスト or cross の sysroot）。x64qemu.libc_elf と同じ役割。"""
    return ELF(LIBC_PATH, checksec=False)


def guest_base(name: str, pid: int, tries: int = 50):
    """`/proc/<pid>/maps` から、ゲストの題材が載っている先頭アドレスを取る。

    aarch64 はネイティブなので、これは PIE のロードベースそのもの（64KB ページなので
    下位 16 ビットは 0 になる）。qemu 越しの x64 では「ホスト側の写しの先頭」で、
    ゲストのアドレスに足して使う。armhf はゲストとホストでアドレスがずれるので、
    maps の先頭を足して読む（Lv23 の注記参照）。
    """
    want = os.path.realpath(binary(name))
    for _ in range(tries):
        try:
            with open(f"/proc/{pid}/maps") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) < 6:
                        continue
                    try:
                        if os.path.realpath(parts[-1]) != want:
                            continue
                    except OSError:
                        continue
                    return int(parts[0].split("-")[0], 16)
        except FileNotFoundError:
            pass
        time.sleep(0.1)
    return None


def read_guest(pid: int, addr: int, n: int, tries: int = 20):
    """ゲストのメモリを `/proc/<pid>/mem` から読む。

    ローダが GOT を書き込んでいる最中の値を掴むことがある（実測: armhf で
    `0x508` と `0x400508` が交互に出た）。**2 回続けて同じ値**になるまで待ってから返す。
    取れなければ None。
    """
    import time

    for _ in range(tries):
        try:
            fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
            try:
                first = os.pread(fd, n, addr)
                time.sleep(0.05)
                second = os.pread(fd, n, addr)
            finally:
                os.close(fd)
        except OSError:
            time.sleep(0.05)
            continue
        if first == second and first.strip(b"\x00"):
            return first
        time.sleep(0.05)
    return None



def read_guest_when(pid: int, addr: int, n: int, ok, tries: int = 100):
    """`ok(value)` が成り立つまで `/proc/<pid>/mem` を読み直す（取れなければ None）。

    `read_guest()` は「2 回続けて同じ値」で*安定*を待つが、**ローダがまだ GOT を
    書き換えていない瞬間**はリンク時の値を安定して返してしまう。実測: x64 の
    `fflush@got` は書き換え前 `0x1070`、後 `0x555555557070`（= base + PLT スタブ）。
    負荷の高いとき（verify の並走中）に、この偽の値を掴んで Lv23 が FAIL した。
    ここでは「リロケート済み」のような**条件**が成り立つまで待つ。
    """
    import time

    for _ in range(tries):
        try:
            fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
            try:
                raw = os.pread(fd, n, addr)
            finally:
                os.close(fd)
        except OSError:
            time.sleep(0.02)
            continue
        if raw and ok(int.from_bytes(raw, "little")):
            return raw
        time.sleep(0.02)
    return None

def libc_base(pid: int):
    """`/proc/<pid>/maps` から libc の先頭アドレス。取れなければ None。

    aarch64 はネイティブでも qemu 越しでも、ゲストの libc はこのプロセスの maps に
    載っている（qemu の場合はゲストのライブラリがそのまま見える）。
    """
    want = os.path.basename(LIBC_PATH)
    try:
        with open(f"/proc/{pid}/maps") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 6 and os.path.basename(parts[-1]) == want:
                    return int(parts[0].split("-")[0], 16)
    except OSError:
        return None
    return None
