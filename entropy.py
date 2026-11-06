#!/usr/bin/env python3
"""ASLR（PIE ベース）と canary のエントロピーを実測する。

  python3 entropy.py --arch aarch64 [--n 200]
  python3 entropy.py --arch x64     [--n 200]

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

# 段階ごとの題材と、canary が何番目の引数に出るか（アーキで違う）
SPEC = {
    "aarch64": {
        "pie_bin": "hello_aarch64_read",
        "fmt_bin": "hello_aarch64_fmt",
        "canary_idx": 41,
        "spawn": None,          # 下で埋める（import を遅らせる）
    },
    "x64": {
        "pie_bin": "hello_pie",
        "fmt_bin": "hello_fmt",
        "canary_idx": 39,
        "spawn": None,
    },
}


def _mapping_base(pid, name):
    """実行ファイルのマッピング先頭。qemu 越しでもゲストのパスで引けるようベース名で照合。"""
    for _ in range(50):
        try:
            with open(f"/proc/{pid}/maps") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 6 and os.path.basename(parts[-1]) == name:
                        return int(parts[0].split("-")[0], 16)
        except OSError:
            # 起動直後の一時的な失敗で諦めない（levels_x64/common.py と同じ扱い）。
            import time
            time.sleep(0.02)
            continue
        import time
        time.sleep(0.02)
    return None


def pie_bases(n, spec):
    bases = []
    for _ in range(n):
        io = spec["spawn"](spec["pie_bin"])
        b = _mapping_base(io.pid, os.path.basename(spec["pie_bin"]))
        io.close()
        if b is not None:
            bases.append(b)
    return bases


def canaries(n, spec):
    vals = []
    for _ in range(n):
        io = spec["spawn"](spec["fmt_bin"])
        io.sendline(f"%{spec['canary_idx']}$p".encode())
        line = io.recvline(timeout=3).decode(errors="replace").strip()
        io.close()
        try:
            vals.append(int(line, 16))
        except ValueError:
            pass
    return vals


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", choices=sorted(SPEC), default="aarch64")
    ap.add_argument("--n", type=int, default=200)
    args = ap.parse_args(argv)

    spec = dict(SPEC[args.arch])
    if args.arch == "aarch64":
        import aarch64qemu as q
    else:
        import x64qemu as q
    spec["spawn"] = q.spawn if args.arch == "x64" else q.process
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
        for i in range(8):
            col = [(c >> (8 * i)) & 0xFF for c in cans]
            print(f"     byte{i}: 種類={len(set(col))} 平均={statistics.mean(col):.1f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
