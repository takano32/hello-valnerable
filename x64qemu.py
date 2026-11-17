#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""x86_64 の題材を、aarch64 ホストでは qemu-user 越しに動かすための小さなヘルパー。

この箱は aarch64 なので、x86_64 のバイナリはそのままでは動かない。`x64/` に
クロスビルドしたものを置き、qemu-x86_64 で起動する。実測で分かったこと:

  * ゲストの動的リンクは `-L /usr/x86_64-linux-gnu` が無いと ld-linux が見つからず落ちる
  * `setarch -R`（ADDR_NO_RANDOMIZE）を付けると、ゲストの SP と libc の配置が
    3 回とも完全に一致した。pwntools の `aslr=False` の代わりにこれを使う
  * ASLR を有効にすると SP は毎回変わる（当たり前だが、測って確かめた）
"""
import os
import platform
import time

from pwn import ELF, process

X64DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "x64")
QEMU = ["qemu-x86_64", "-L", "/usr/x86_64-linux-gnu"]
HOST_IS_X64 = platform.machine() in ("x86_64", "amd64")

# ゲストの libc はホストのアーキテクチャで置き場所が違う。
#   aarch64 ホスト … cross の libc（/usr/x86_64-linux-gnu/lib/…）を qemu が使う
#   x86_64 ホスト  … そのホスト自身の libc をそのまま使う（ネイティブ実行）
# 先に存在するほうを採る。CI の ubuntu-26.04（x64）と ubuntu-26.04-arm（arm64）の
# 両方で、この解決だけで動く。
_LIBC_CANDIDATES = (
    "/lib/x86_64-linux-gnu/libc.so.6",
    "/usr/lib/x86_64-linux-gnu/libc.so.6",
    "/usr/x86_64-linux-gnu/lib/libc.so.6",
)


def _find_libc() -> str:
    for p in _LIBC_CANDIDATES:
        if os.path.exists(p):
            return p
    return _LIBC_CANDIDATES[-1]


# HELLO_LIBC で明示できる（別ディストロの libc を -L で当てて試すとき用）
LIBC_PATH = os.environ.get("HELLO_LIBC") or _find_libc()


def binary(name: str) -> str:
    """`x64/` に置いたクロスビルド済みバイナリのパス。"""
    return os.path.join(X64DIR, name)


def spawn(name: str, no_aslr: bool = True):
    """題材を起動する。ホストが x86_64 ならそのまま、違えば qemu 経由。"""
    path = binary(name)
    if HOST_IS_X64:
        return process(path, aslr=not no_aslr)
    cmd = (["setarch", "-R"] if no_aslr else []) + QEMU + [path]
    return process(cmd)


def argv(name: str, no_aslr: bool = False):
    """subprocess で起動するときのコマンド列。[BIN] の代わりに使う。"""
    path = binary(name)
    if HOST_IS_X64:
        return [path]
    pre = ["setarch", "-R"] if no_aslr else []
    return pre + QEMU + [path]


def libc_elf():
    """ゲストの libc を ELF として返す（アドレスは呼び出し側で入れる）。

    `elf.libc` はホストの ldd に頼るので、クロスビルドしたバイナリでは None になる。
    """
    return ELF(LIBC_PATH, checksec=False)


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
    """qemu プロセスの maps から、ゲストの libc が載っている先頭アドレスを取る。"""
    want = os.path.realpath(LIBC_PATH)
    try:
        with open(f"/proc/{pid}/maps") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 6 or "libc" not in parts[-1]:
                    continue
                if os.path.realpath(parts[-1]) != want:
                    continue
                return int(parts[0].split("-")[0], 16)
    except OSError:
        return None
    return None


def guest_base(name: str, pid: int, tries: int = 50):
    """`/proc/<pid>/maps` から、ゲストの題材が載っている先頭アドレスを取る。

    qemu はゲストのバイナリを自分の maps にファイル名付きで写すので、ホストで
    そのまま走らせたときと qemu 越しのときで同じ手順で読める。プロセスが立ち上がった
    直後は maps がまだ揃っていないことがあるので、少し待つ。
    """
    want = os.path.realpath(binary(name))
    for _ in range(tries):
        try:
            with open(f"/proc/{pid}/maps") as fp:
                for line in fp:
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


def libc_for(pid: int):
    """ゲストの libc を、実際に載っているベースでリベースして返す。"""
    libc = ELF(LIBC_PATH, checksec=False)
    base = libc_base(pid)
    if base is not None:
        libc.address = base
    return libc


def libc_ret_offset(idx: int = 41, name: str = "hello_fmt", tries: int = 20):
    """「main から戻る先（libc 内）」が libc 先頭から何バイトかを1回だけ実測する。

    以前は `LIBC_RET_OFF = 0x2a601` を定数で持っていたが、これは cross の libc 用の値で、
    ホストのディストロが違えば当然ズレる（CI のネイティブ x64 では別物になる）。
    「攻撃側は使う libc を知っている」という前提を、定数の埋め込みではなく
    手元の libc での実測として表すための道具。

    較正用にプロセスを1つ余分に起動するだけで、本番のプロセスには maps を読ませない。
    """
    for _ in range(tries):
        io = spawn(name, no_aslr=False)
        try:
            io.sendline(f"%{idx}$p".encode())
            line = io.recvline(timeout=5).decode(errors="replace").strip()
            ret = int(line, 16)
            base = libc_base(io.pid)
        except (ValueError, OSError):
            io.close()
            continue
        io.close()
        if base is None:
            continue
        off = ret - base
        if 0 < off < 0x200000:
            return off
    return None
