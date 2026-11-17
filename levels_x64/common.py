"""x64 の各段階で共有する道具。

`x64qemu`（qemu 越しの起動・ゲストの libc）と pwn の道具を1か所にまとめ、
各段階のモジュールは `from .common import *` で受け取る。
pty を使う段階（書式文字列・`read` リーク）の対話補助と、`/proc/<pid>/maps` から
実行ファイルのベースを取る関数もここに置く（3本のスクリプトに写経されていた）。
"""
import argparse      # noqa: F401  （段階によっては --leak などのフラグを自前で持つ）
import json
import os
import pty
import select
import subprocess  # noqa: F401  （段階によっては subprocess.Popen を直接使う）
import sys            # noqa: F401
import termios
import time
import tty            # noqa: F401

import fmtpayload      # noqa: F401  （%hn ラダー。x64 の Lv15 が使う）

from pwn import *      # noqa: F401,F403  （ELF/ROP/flat/p16/p64/context/log など）
from pwn import context

from x64qemu import (LIBC_PATH, argv, binary, guest_base, libc_base, libc_elf,  # noqa: F401
                     libc_for, libc_ret_offset, spawn)

# 段階の出力は pwntools の log.* を使っているものと print を使っているものが混在して
# いるので、info にしておく（error にすると log 側の出力＝判定マーカーが消える）。
# **グローバルの arch は書き換えない。** ここで `context.clear(arch="amd64")` すると、
# 同じプロセスで levels_aarch64 / levels_armhf を import したときにアセンブラが入れ替わり、
# import 順で `no such instruction: 'svc'` になる（テストの実行順で実際に踏んだ）。
# アセンブルする側が `with context.local(arch=…)` で囲む。
context.log_level = "info"




def use_arch() -> None:
    """このアーキのグローバル `context` を設定する（段階を走らせる直前に呼ぶ）。

    import 時に設定すると、同じプロセスで別アーキを import した順でアセンブラと語長が
    入れ替わる（`no such instruction: 'svc'` / `flat()` が 4 バイトで詰める / `ROP()` が
    `pack(): number does not fit within word_size` で落ちる）。**走らせる直前に固定する**のが
    唯一 import 順に依らない置き方。呼び出しは `run_level()` の1か所。
    """
    context.clear(arch="amd64", os="linux")
    context.log_level = "info"

def flat_arch(*args, **kw):
    """このアーキの `context` で `flat()` する（グローバルを汚さない）。

    `flat()` は int を `context.arch` の語長で詰めるので、グローバルの arch が
    `i386`（pwntools の既定）のままだと **4 バイトで詰めて壊れる**。T432 で import 時の
    `context.clear(arch=…)` をやめたときに実際に踏んだ（x64 Lv3/Lv5/Lv6/Lv21 が落ちた）。
    """
    with context.local(arch="amd64", os="linux"):
        return flat(*args, **kw)

def set_tty(fd):
    """pty の子側を raw にする（改行の書き換えを止める）。"""
    iflag, oflag, cflag, lflag, isp, osp, cc = termios.tcgetattr(fd)
    iflag &= ~(termios.IXON | termios.IXOFF | termios.ICRNL)
    oflag &= ~termios.OPOST
    lflag &= ~(termios.ECHO | termios.ICANON | termios.ISIG)
    termios.tcsetattr(fd, termios.TCSANOW, [iflag, oflag, cflag, lflag, isp, osp, cc])


def set_tty_canonical(fd):
    """^D（VEOF）を「read の EOF」として使いたい段階用の pty 設定。

    `set_tty` は ICANON も落とす（raw）ので、^D はただの 1 バイトとして read に渡り、
    read は 0 を返さない ＝ 題材のループが終わらず main が return しない
    （x64 Lv5/Lv6/Lv7 が「シェルを取れていないのに PASS」していた原因）。
    ここでは ICANON を残し、エコー・出力変換・シグナルだけ止める。

    編集用の特殊文字（VERASE など）も潰す。ペイロードに 0x7f や 0x15 が入ると
    端末側が「1文字消す／行を消す」と解釈して read に届かないため。
    """
    iflag, oflag, cflag, lflag, isp, osp, cc = termios.tcgetattr(fd)
    iflag &= ~(termios.IXON | termios.IXOFF | termios.ICRNL | termios.INLCR
               | termios.ISTRIP | termios.IGNCR)
    oflag &= ~termios.OPOST   # \n→\r\n 変換を無効化。忘れるとリーク値に 0x0d が混入する。
    lflag &= ~(termios.ECHO | termios.ECHOE | termios.ECHOK | termios.ECHONL
               | termios.ISIG | termios.IEXTEN)
    lflag |= termios.ICANON
    cc = list(cc)
    for k in (termios.VERASE, termios.VKILL, termios.VWERASE, termios.VREPRINT,
              termios.VLNEXT, termios.VINTR, termios.VQUIT, termios.VSUSP):
        cc[k] = b"\x00"
    cc[termios.VEOF] = b"\x04"   # Ctrl-D = EOF
    termios.tcsetattr(fd, termios.TCSANOW, [iflag, oflag, cflag, lflag, isp, osp, cc])


def reap(p, timeout: float = 5.0) -> None:
    """子プロセスを殺してから reap する（ゾンビを残さない）。

    `p.kill()` だけだと、親が `wait()` するまで子はゾンビのまま残る。実測では
    `kill()` した 10 個が 10 個とも `Z` になった（`kill()` + `wait()` なら 0 個）。
    lv05 のように 1 段階で 20 回起動するものがあり、`--all` / `--repeat` は同じ
    プロセスで回るので、同時ゾンビが数十になり得る。Lv13 の fork サーバと重なると
    pid 上限で `EAGAIN` → 「canary を確定できなかった」という原因と無関係な FAIL になる。
    """
    try:
        p.kill()
        p.wait(timeout=timeout)
    except Exception:            # noqa: BLE001  すでに死んでいる / 待てない は無視してよい
        pass


def read_for(fd, t=0.4):
    """fd から、指定時間ぶん出力が止まるまで読む。"""
    # **単調時計**を使う。time.time() は NTP の補正や夏時間の切り替えで飛ぶので、
    # 読み取りの待ち時間が伸び縮みする（過去に戻ると無限に近く待つ）。T433。
    out, end = b"", time.monotonic() + t
    while time.monotonic() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                d = os.read(fd, 4096)
            except OSError:
                break
            if not d:
                break
            out += d
            end = time.monotonic() + t
    return out


def base_of(pid, name, tries=50):
    """実行ファイルのマッピング先頭。qemu 越しでも引けるようベース名で照合する。"""
    want = os.path.basename(name)
    for _ in range(tries):
        try:
            with open(f"/proc/{pid}/maps") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 6 and os.path.basename(parts[-1]) == want:
                        return int(parts[0].split("-")[0], 16)
        except OSError:
            # 起動直後は /proc/<pid>/maps がまだ無いことがある。即 None にすると
            # 一時的な失敗が「取れない」として固定される（armhf 側はリトライしていた）。
            time.sleep(0.02)
            continue
        time.sleep(0.02)
    return None


def preflight(binary_name: str, expect) -> bool:
    """checksec で実際の緩和策を確認する（aarch64 側と同じ。`expect` が None なら何もしない）。

    `expect` は registry.py の値で、`x64/` のビルド済みバイナリを checksec で実測したもの。
    checksec が無い環境では確認をスキップする。
    """
    if not expect:
        return True
    path = binary(binary_name)
    try:
        out = subprocess.run(["checksec", "--file=" + path, "--output=json"],
                             capture_output=True, text=True, timeout=20).stdout
        got = json.loads(out)[path]
    except Exception as e:                     # checksec が無い / 出力が読めない
        # **fail-open にしない。** ここで True を返すと、checksec が無い環境では台帳の
        # `expect`（3アーキ × 21段階 × 5キー）が丸ごと無検査のまま「PASS」になる。
        # 「確認できない」は「確認できた」ではない（T65）。
        log.failure(f"checksec で確認できない（{e}）。緩和策の突き合わせができないので FAIL にする"
                    "（apt install checksec）")
        return False

    bad = {k: (expect[k], got[k]) for k in expect if got[k] != expect[k]}
    if bad:
        for k, (want, have) in bad.items():
            log.failure(f"{binary_name}: {k} は {want} のはずが {have}")
        log.failure("ビルドオプションが README とずれている。make x64 で作り直すこと")
        return False
    log.info(f"{binary_name}: " + " ".join(f"{k}={got[k]}" for k in expect))
    return True


# 段階は「落ちること」が期待の場面が多い（SIGSEGV / abort を意図的に起こす）。core を残すと
# 1本あたり 11MB が積み上がる（実測: 782 本 ＝ 7.3GB、`verify*.sh` の ulimit だけでは
# `make lv` のような単発実行が漏れる）。ここでプロセス自身の上限を下げておく。
try:
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
except Exception:          # 環境によっては下げられない
    pass
