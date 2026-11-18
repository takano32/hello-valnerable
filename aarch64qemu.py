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

from pwn import ELF, process as _process

from qemu_common import (
    find_libc,
    find_qemu,
    find_sysroot,
    is_host_arch,
    proc_maps_base,
    read_guest,  # noqa: F401
    read_guest_when,  # noqa: F401
    validate_binary_name,
)

AARCH64_ROOT = os.path.dirname(os.path.abspath(__file__))
_LIBC_CANDIDATES = (
    "/lib/aarch64-linux-gnu/libc.so.6",
    "/usr/lib/aarch64-linux-gnu/libc.so.6",
    "/usr/aarch64-linux-gnu/lib/libc.so.6",
    "/lib/libc.so.6",
    "/usr/lib/libc.so.6",
)
LIBC_PATH = find_libc(_LIBC_CANDIDATES)
_QEMU_BIN = find_qemu(("qemu-aarch64", "qemu-aarch64-static"), "HELLO_QEMU_AARCH64")
_SYSROOT = find_sysroot(("/usr/aarch64-linux-gnu",), "HELLO_AARCH64_SYSROOT", LIBC_PATH)
QEMU = [_QEMU_BIN, "-L", _SYSROOT]
# HELLO_QEMU=1 を立てると、aarch64 ホストでも qemu 越しに起動する（qemu 経路の手元試験用）。
HOST_IS_AARCH64 = is_host_arch(("aarch64", "arm64", "arm64v8")) and not os.environ.get("HELLO_QEMU")


def binary(name: str) -> str:
    """リポジトリ直下にビルドされる aarch64 バイナリのパス。"""
    return validate_binary_name(AARCH64_ROOT, name)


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
    return proc_maps_base(pid, os.path.realpath(binary(name)), mode="realpath", tries=tries, interval=0.1)


def libc_base(pid: int, tries: int = 1):
    """`/proc/<pid>/maps` から libc の先頭アドレス。取れなければ None。

    aarch64 はネイティブでも qemu 越しでも、ゲストの libc はこのプロセスの maps に
    載っている（qemu の場合はゲストのライブラリがそのまま見える）。
    """
    return proc_maps_base(pid, os.path.basename(LIBC_PATH), mode="basename", tries=tries, interval=0.02)
