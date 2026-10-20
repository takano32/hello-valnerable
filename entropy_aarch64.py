#!/usr/bin/env python3
"""aarch64 の ASLR / canary のエントロピーを実測する。

  python3 entropy_aarch64.py [--n 200]

- PIE ベースは /proc/<pid>/maps から読む（低位 12 ビットは必ず 0）
- canary は Lv5 の書式文字列（%41$p）で読む。プロセスをまたいで何ビット動くかを見る
出力はそのまま教材に貼れる形にしてある。
"""
import argparse
import statistics

from pwn import context, process

context.arch = "aarch64"
context.log_level = "error"

def pie_bases(n):
    bases = []
    for _ in range(n):
        io = process("./hello_aarch64_read")
        for line in open(f"/proc/{io.pid}/maps"):
            if "hello_aarch64_read" in line and "r-xp" in line:
                bases.append(int(line.split("-")[0], 16))
                break
        io.close()
    return bases

def canaries(n):
    vals = []
    for _ in range(n):
        io = process("./hello_aarch64_fmt")
        io.sendline(b"%41$p")
        line = io.recvline(timeout=3).decode().strip()
        io.close()
        try:
            vals.append(int(line, 16))
        except ValueError:
            pass
    return vals

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=200)
    args = ap.parse_args()

    bases = pie_bases(args.n)
    uniq = len(set(bases))
    span = (max(bases) - min(bases)) >> 12
    low_bits_zero = all(b & 0xFFF == 0 for b in bases)
    print(f"PIE: n={len(bases)} ユニーク={uniq} ページ換算レンジ={span} "
          f"（約 2^{span.bit_length() if span else 0}） 低位12ビットは常に0={low_bits_zero}")
    print(f"     最小={min(bases):#x} 最大={max(bases):#x}")

    cans = canaries(args.n)
    print(f"canary: n={len(cans)} ユニーク={len(set(cans))}")
    if cans:
        lsb_zero = sum(1 for c in cans if (c & 0xFF) == 0)
        print(f"     最下位バイトが 0x00 の割合={lsb_zero}/{len(cans)}")
        for i in range(8):
            col = [(c >> (8 * i)) & 0xFF for c in cans]
            print(f"     byte{i}: 種類={len(set(col))} 平均={statistics.mean(col):.1f}")

if __name__ == "__main__":
    main()
