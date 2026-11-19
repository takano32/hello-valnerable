"""ASLR（PIE ベース）と canary のエントロピーを実測する。

  python3 entropy.py --arch aarch64 [--n 200]
  python3 entropy.py --arch x64     [--n 200]
  python3 entropy.py --arch armhf   [--n 200]

- PIE ベースは /proc/<pid>/maps から読む（低位 12 ビットは必ず 0 = ページ境界）
- canary は書式文字列のリークで読む。プロセスをまたいで何ビット動くかを見る
- x64 では **ベースの下位 16 ビットが何通りあるか** も出す。これが Lv18（戻り先の
  下位 2 バイト書き換え）で何通り試す必要があるかの根拠になる
- 出力はそのまま教材に貼れる形

qemu 越しに走らせるとゲストの PIE は固定なので「1 通り」になる。それは環境の性質で
あって、ネイティブのローダの性質ではない（付録D.5）。
"""
import argparse
import os
import statistics
import sys

from pwn import context

from qemu_common import proc_maps_base

# 段階ごとの題材と、canary が何番目の引数に出るか（アーキで違う）
SPEC = {
    "aarch64": {
        "pie_bin": "hello_aarch64_read",
        "fmt_bin": "hello_aarch64_fmt",
        "canary_idx": 41,
        "positional": True,
        "word_bytes": 8,
        "spawn": None,          # 下で埋める（import を遅らせる）
    },
    "x64": {
        "pie_bin": "hello_pie",
        "fmt_bin": "hello_fmt",
        "canary_idx": 39,
        "positional": True,
        "word_bytes": 8,
        "spawn": None,
    },
    "armhf": {
        "pie_bin": "hello_armhf_fmt",
        "fmt_bin": "hello_armhf_fmt",
        "canary_idx": 69,
        "positional": False,
        "word_bytes": 4,
        "spawn": None,
    },
}


def _mapping_base(pid, name):
    """実行ファイルのマッピング先頭。qemu 越しでもゲストのパスで引けるようベース名で照合。"""
    return proc_maps_base(pid, name, mode="basename", tries=50, interval=0.02)


def pie_bases(n, spec):
    bases = []
    for _ in range(n):
        io = spec["spawn"](spec["pie_bin"])
        try:
            b = _mapping_base(io.pid, os.path.basename(spec["pie_bin"]))
        finally:
            io.close()
        if b is not None:
            bases.append(b)
    return bases


def _probe_canary(io, spec) -> str:
    """位置指定（x64/aarch64）または `%p` 連打（armhf）で canary トークン文字列を読む。"""
    idx = spec["canary_idx"]
    if spec.get("positional", True):
        io.sendline(f"%{idx}$p".encode())
        return io.recvline(timeout=3).decode(errors="replace").strip()
    io.sendline(b"%p." * 79 + b"%p")
    toks = io.recvrepeat(0.4).decode(errors="replace").strip().split(".")
    return toks[idx - 1] if len(toks) >= idx else ""


def canaries(n, spec):
    """書式文字列リークを `n` 回繰り返して canary サンプル一覧を返す。"""
    vals = []
    fails = 0
    for _ in range(n):
        io = spec["spawn"](spec["fmt_bin"])
        try:
            line = _probe_canary(io, spec)
        finally:
            io.close()
        try:
            vals.append(int(line, 16))
        except ValueError:
            fails += 1
    if fails:
        print(f"警告: canary 読み取り失敗 {fails}/{n} 回", file=sys.stderr)
    return vals


def _spawn_with_aslr(arch: str):
    """3 アーキ共通の `(name) -> process` ランチャ（armhf 以外は ASLR を有効化）。"""
    if arch == "aarch64":
        import aarch64qemu as q
        return lambda b: q.spawn(b, no_aslr=False)
    if arch == "x64":
        import x64qemu as q
        return lambda b: q.spawn(b, no_aslr=False)
    import armhfqemu as q
    return q.spawn


def main(argv=None):
    """指定アーキの PIE / canary エントロピーを計測して標準出力へ要約する。"""
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", choices=sorted(SPEC), default="aarch64")
    ap.add_argument("--n", type=int, default=200)
    ap.add_argument("--canary-idx", type=int, default=None,
                    help="書式文字列中の canary の位置指定インデックスを上書き（T159）")
    args = ap.parse_args(argv)

    spec = dict(SPEC[args.arch])
    if args.canary_idx is not None:
        spec["canary_idx"] = args.canary_idx
    spec["spawn"] = _spawn_with_aslr(args.arch)
    context.log_level = "error"

    print(f"== {args.arch}（n={args.n}）==")
    bases = pie_bases(args.n, spec)
    if bases:
        span = (max(bases) - min(bases)) >> 12
        lows = sorted({b & 0xFFFF for b in bases})
        print(f"PIE: n={len(bases)} ユニーク={len(set(bases))} ページ換算レンジ={span} "
              f"（約 2^{span.bit_length() if span else 0}） "
              f"低位12ビットは常に0={all(b & 0xFFF == 0 for b in bases)}")
        print(f"     最小={min(bases):#x} 最大={max(bases):#x}")
        print(f"     下位16ビット: {[hex(v) for v in lows]}（{len(lows)} 通り）"
              f" ← 下位2バイト書き換えで試す候補数")
    else:
        print("PIE: ベースを読めなかった（qemu がまだマップしていない可能性）")

    cans = canaries(args.n, spec)
    print(f"canary: n={len(cans)} ユニーク={len(set(cans))}")
    if cans:
        lsb_zero = sum(1 for c in cans if (c & 0xFF) == 0)
        print(f"     最下位バイトが 0x00 の割合={lsb_zero}/{len(cans)}")
        for i in range(spec.get("word_bytes", 8)):
            col = [(c >> (8 * i)) & 0xFF for c in cans]
            print(f"     byte{i}: 種類={len(set(col))} 平均={statistics.mean(col):.1f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
