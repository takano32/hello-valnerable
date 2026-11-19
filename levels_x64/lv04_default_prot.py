"""デフォルトの防御機構が全部有効な `hello`(= make で作る通常ビルド)に対する探索（exploit_default.py の段階）。

  cc -Wall -o hello hello.c
  → Full RELRO / Stack Canary / NX / PIE、加えて ASLR(=2) も有効。

結論: このバグは本物(スタックバッファオーバーフロー)だが、`hello` 単体では RCE に
到達できない。理由を 2 点、実測で示す。

  (1) Canary がオーバーフローを検知して abort する(SIGABRT)。
      buf→canary は 264 バイト。saved RIP に届く前に必ず canary(LSB=0x00)を壊すので
      関数リターン時に __stack_chk_fail で落ちる。
  (2) リークの口が無い。echo は `printf("%s\n", buf)`(=puts)で、しかも scanf("%s") は
      読み込んだトークンを自動で null 終端する。canary の LSB(0x00)を上書きしても、
      その直後に scanf が null を書くため、puts は canary 上位バイトを出力できない。
      → canary も PIE ベースも libc ベースも一切漏れない。

リークが取れない以上、Canary も PIE も ASLR も破れず、NX でシェルコードも置けない。
「脆弱だが(この実装・この入出力では)悪用してシェルを取れない」ことの実演。

学習・検証目的のみ。
"""
from .common import *

from . import marker as stage_marker


BIN = "hello"
OFFSET_TO_CANARY = 264   # gdb で確認: buf→canary




def demo_canary_aborts():
    """(1) オーバーフロー → canary 検知 → SIGABRT を確認。"""
    p = subprocess.run(argv(BIN), input=b"A" * 400 + b"\n",
                       capture_output=True)
    sig = -p.returncode if p.returncode < 0 else None
    stderr_s = p.stderr.decode(errors="replace").strip() or "(なし)"
    status_s = f"signal {sig} (6=SIGABRT)" if sig else f"exit {p.returncode}"
    log.info(f"[証拠 1] 400B 入力: stderr={stderr_s} / 終了={status_s}")
    if sig == 6:
        log.success("canary がオーバーフローを検知して abort した")
    return sig == 6


def demo_no_leak():
    """(2) canary LSB を上書きしても上位バイトが漏れないことを PTY で確認。"""
    master_fd, slave_fd = pty.openpty()
    set_tty_canonical(slave_fd)
    p = subprocess.Popen(argv(BIN), stdin=slave_fd, stdout=slave_fd, stderr=slave_fd, close_fds=True, start_new_session=True)
    os.close(slave_fd)

    payload = b"A" * OFFSET_TO_CANARY + b"B"   # 末尾 B が canary の LSB を上書き
    try:
        os.write(master_fd, payload + b"\n")   # 改行でトークン終端 → puts が echo
        time.sleep(0.2)
        body = read_for(master_fd).split(b"\n")[0].rstrip(b"\r")
    finally:
        reap(p)
        os.close(master_fd)

    leaked = len(body) - len(payload)
    log.info(
        f"[証拠 2] canary LSB 上書き echo: 送信={len(payload)}B echo={len(body)}B "
        f"漏出={leaked}B 末尾={body[-8:].hex()}"
    )
    if leaked == 0:
        log.success("scanf の NUL 終端により 0 バイト = canary は漏れない")
    return leaked == 0


def main() -> bool:
    """「落ちないこと」ではなく「canary で止まること」と「漏れないこと」を確かめる。

    以前は結論の文を無条件に print していたので、題材が変わって防御が外れていても PASS した
    （verify は marker の文字列を見るだけなので、無条件の print は判定にならない）。
    """
    log.info("=== デフォルト防御（Full RELRO/Canary/NX/PIE/ASLR）下の hello 探索 ===")
    aborted = demo_canary_aborts()
    no_leak = demo_no_leak()
    ok = aborted and no_leak
    if ok:
        # この段階で直接観測しているのは (1) Stack Canary による SIGABRT と (2) scanf の NUL 終端による
        # 0 バイトリークの 2 点（PIE / NX 単体の阻止効果は Lv2 / Lv3 の対照実験で実証済み。T351）。
        log.info(
            "[結論] バグは本物だが、第1壁の canary abort と scanf の 0B リークで止まり、"
            "リーク口無しではシェルには到達できない（PIE/NX 単体は Lv2/Lv3 で対照済み）"
        )
        print(stage_marker(4))
    else:
        log.failure(f"期待と違う（canary abort={aborted} / leak 無し={no_leak}）")
    return ok


def run() -> bool:
    """段階を実行して成否だけを返す（CLI が RESULT 行を出す）。

    旧スクリプトの `main()` は「成功なら return 0 / 失敗なら return 1」のもの、
    何も返さず print で終わるもの、`sys.exit(0/1)` で終わるものが混在しているので、
    3つとも同じ意味に畳む（None は成功、SystemExit はそのコード）。
    """
    # main() は bool を返す（None を成功扱いにすると、何も判定していない段階が PASS する）
    return bool(main())
