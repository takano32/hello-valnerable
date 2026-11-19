"""期待どおり動くかだけを見る段階（1 / 2 / 3 / 4 / 7 / 8 / 9）の中身。

段階ごとの違いは `registry.py` の期待値（バイナリ・ASLR・緩和策）で表す。
"""
from .common import *

from . import marker as stage_marker

from . import normalize
from .registry import LEVELS


def run_simple(level: int) -> bool:
    """段階の成否を返し、成功したら台帳のマーカーを出力する。

    verify.sh は「終了コード」ではなく「台帳の marker が出力に出たか」で判定するので、
    ここで必ず 1 行出す（Lv4/8/9 のように「攻撃が通らないことが成功」の段階は、
    これまで何も出力しておらず、判定が終了コード任せになっていた）。
    """
    ok = _run_simple(level)
    if ok:
        marker = LEVELS[normalize(level)].get("marker") or ""
        if marker:
            print(marker)
    return ok


def _run_simple(level: int) -> bool:
    e = LEVELS[normalize(level)]
    bin_name, use_aslr = e["binary"], e["aslr"]
    elf = ELF(binary(bin_name), checksec=False)

    if level == 8:
        # 番外: 溢れないことの確認。300 バイト流しても読み取りは 255 で切り詰められる。
        ok = True
        for size in (300, 4096):
            out, st = send_and_collect(spawn(bin_name, no_aslr=not use_aslr), b"A" * size, timeout=5.0)
            lens = [ln.split()[0] for ln in out.splitlines() if ln.startswith("len=")]
            hit = "len=255" in out and st == 0
            log.info(f"{size} バイト -> exit={st} 読み取り {lens} 切り詰め={'あり' if hit else 'なし'}")
            ok = ok and hit
        # 陰性対照: 幅指定の無い `hello_aarch64_prot` に同じ 300 バイトを流すと canary で SIGABRT (-6) になる（T353）。
        ctrl_out, ctrl_st = send_and_collect(spawn("hello_aarch64_prot", no_aslr=False), b"A" * 300, timeout=5.0)
        ctrl_aborted = ctrl_st == -6 and "stack smashing" in ctrl_out
        log.info(f"対照 hello_aarch64_prot（幅指定なし）300B -> exit={ctrl_st} stack smashing={ctrl_aborted}")
        ok = ok and ctrl_aborted
        log.info("Lv8: scanf(\"%255s\") は必ず 255 文字で止まる（対照は SIGABRT）")
        return ok

    if level == 9:
        # 番外: カナリアが付かないことの確認（T74/T353: 300B の全文 echo・4096B の SIGSEGV・スタック版対照を見る）。
        ok = True
        for size, want_st in ((300, 0), (4096, -11)):
            out, st = send_and_collect(
                spawn(bin_name, no_aslr=not use_aslr), b"A" * size, timeout=3.0, decode=False
            )
            log.info(f"Lv9 ({size}B): exit status = {st}（期待値={want_st}）")
            if size == 300:
                text = out.decode(errors="replace")
                print(text[-OUT_TAIL:])
                # 256B の .bss バッファを越えて 300 個の 'A' がそのまま echo されたことも確認する（T353）。
                ok = ok and (out.count(b"A") >= 300)
            ok = ok and (st == want_st)
        # 対照: スタック配列＋canary の `hello_aarch64_prot` は同じ 300B で SIGABRT (-6) になる（T353）。
        ctrl_out, ctrl_st = send_and_collect(spawn("hello_aarch64_prot", no_aslr=False), b"A" * 300, timeout=5.0)
        ctrl_aborted = ctrl_st == -6 and "stack smashing" in ctrl_out
        log.info(f"対照 hello_aarch64_prot（スタック+canary）300B -> exit={ctrl_st} stack smashing={ctrl_aborted}")
        return ok and ctrl_aborted

    if level == 7:
        win = elf.symbols["win"]
        raw = p64(win)
        log.info(f"win = {win:#x}")
        if not clean(raw):
            log.failure("win のアドレスに空白バイトが入っている")
            return False
        out, _st = send_and_collect(spawn(bin_name, no_aslr=not use_aslr), b"A" * OFFSET + raw, timeout=5.0)
        print(out[-OUT_TAIL:])
        return stage_marker(7) in out

    # 段階ごとの execve ガジェット（固有マーカーを出す）。Lv4 だけは canary で abort する前提のため共通ガジェットを使う。
    per_stage = f"gadget_exec_cmd_lv{level}" in elf.symbols
    if not per_stage and level != 4:
        log.failure(f"Lv{level}: 段階固有ガジェット gadget_exec_cmd_lv{level} が {bin_name} に無い")
        return False
    win = elf.symbols[f"gadget_exec_cmd_lv{level}"] if per_stage else elf.symbols["gadget_exec_cmd"]
    # 判定文字列は台帳（registry.py）が唯一の正（T69: 台帳外のフォールバック文字列を持たない）。
    mark = stage_marker(level)
    raw = p64(win)
    log.info(f"gadget_exec_cmd = {win:#x} (marker={mark})")

    out, st = send_and_collect(spawn(bin_name, no_aslr=not use_aslr), b"A" * OFFSET + raw, timeout=5.0)

    if level == 4:
        print(out[-OUT_TAIL:])
        log.info(f"exit status = {st}")
        ok = st == -6 and "stack smashing" in out and "GADGET_EXEC_UNEXPECTED" not in out
        # 既定防御フルのうち、この単発送信で最初に発火して止める壁は Stack Canary（SIGABRT, rc=-6）。
        # PIE と NX 単体の阻止効果は Lv2 / Lv3 の 1 フラグ差対照で個別に確認済み（T351）。
        log.info("Lv4: 既定防御の第1壁（カナリア）で abort し乗っ取り不可" if ok else "Lv4: 想定と違う結果")
        return ok

    if not clean(raw):
        log.failure("ガジェットのアドレスに空白バイトが入っている")
        return False
    print(out[-OUT_TAIL:])
    return mark in out
