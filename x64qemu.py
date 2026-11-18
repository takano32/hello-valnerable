"""x86_64 の題材を、aarch64 ホストでは qemu-user 越しに動かすための小さなヘルパー。

この箱は aarch64 なので、x86_64 のバイナリはそのままでは動かない。`x64/` に
クロスビルドしたものを置き、qemu-x86_64 で起動する。実測で分かったこと:

  * ゲストの動的リンクは `-L /usr/x86_64-linux-gnu` が無いと ld-linux が見つからず落ちる
  * `setarch -R`（ADDR_NO_RANDOMIZE）を付けると、ゲストの SP と libc の配置が
    3 回とも完全に一致した。pwntools の `aslr=False` の代わりにこれを使う
  * ASLR を有効にすると SP は毎回変わる（当たり前だが、測って確かめた）
"""
import os

from pwn import ELF, process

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

X64DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "x64")
HOST_IS_X64 = is_host_arch(("x86_64", "amd64", "x64"))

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

# HELLO_LIBC で明示できる（別ディストロの libc を -L で当てて試すとき用）
LIBC_PATH = find_libc(_LIBC_CANDIDATES)
_QEMU_BIN = find_qemu(("qemu-x86_64", "qemu-x86_64-static"), "HELLO_QEMU_X64")
_SYSROOT = find_sysroot(("/usr/x86_64-linux-gnu",), "HELLO_X64_SYSROOT", LIBC_PATH)
QEMU = [_QEMU_BIN, "-L", _SYSROOT]


def binary(name: str) -> str:
    """`x64/` に置いたクロスビルド済みバイナリのパス。"""
    return validate_binary_name(X64DIR, name)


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


def libc_base(pid: int, tries: int = 50):
    """qemu プロセスの maps から、ゲストの libc が載っている先頭アドレスを取る（maps 遅延をリトライ。T75）。"""
    want = os.path.realpath(LIBC_PATH)
    return proc_maps_base(
        pid, want, mode="libc", tries=tries, interval=0.1, want_basename=os.path.basename(want)
    )


def guest_base(name: str, pid: int, tries: int = 50):
    """`/proc/<pid>/maps` から、ゲストの題材が載っている先頭アドレスを取る。

    qemu はゲストのバイナリを自分の maps にファイル名付きで写すので、ホストで
    そのまま走らせたときと qemu 越しのときで同じ手順で読める。プロセスが立ち上がった
    直後は maps がまだ揃っていないことがあるので、少し待つ。
    """
    return proc_maps_base(pid, os.path.realpath(binary(name)), mode="realpath", tries=tries, interval=0.1)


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
    from pwn import log

    for attempt in range(1, tries + 1):
        io = spawn(name, no_aslr=False)
        line = ""
        ret = None
        base = None
        try:
            io.sendline(f"%{idx}$p".encode())
            line = io.recvline(timeout=5).decode(errors="replace").strip()
            if not line:
                log.debug(f"libc_ret_offset attempt {attempt}: 応答が空（タイムアウト／切断）")
                continue
            ret = int(line, 16)
            base = libc_base(io.pid)
        except (ValueError, OSError, EOFError) as e:
            log.debug(f"libc_ret_offset attempt {attempt}: 較正失敗 ({line!r}): {e}")
            continue
        finally:
            io.close()
        if base is None:
            log.debug(f"libc_ret_offset attempt {attempt}: libc_base が取得できず")
            continue
        off = ret - base
        if 0 < off < 0x200000:
            return off
    log.warning(f"libc_ret_offset: {tries} 回試しても較正できなかった")
    return None
