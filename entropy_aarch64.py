#!/usr/bin/env python3
"""互換の入口。中身は entropy.py（`--arch aarch64` を付けて呼ぶだけ）。

  python3 entropy_aarch64.py [--n 200]
"""
import sys

from entropy import main

if __name__ == "__main__":
    sys.exit(main(["--arch", "aarch64"] + sys.argv[1:]))
