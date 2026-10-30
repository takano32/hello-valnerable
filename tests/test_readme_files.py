# -*- coding: utf-8 -*-
"""主要なファイルが README のどこかで説明されているかを見る。

`exploit_armhf.py` が README に一行も出てこないまま 16 段階ぶん育てていた、という
抜けが実際にあった（入口が説明されていないと読者はたどり着けない）。
"""
import glob
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TARGETS = (
    "exploit_*.py",
    "verify*.sh",
    "fmtpayload.py",
    "aarch64qemu.py",
    "x64qemu.py",
    "armhfqemu.py",
    "entropy.py",
    "cet_probe.c",
    "sigframe_dump*.c",
    "tools/*.py",
    "tools/*.sh",
    "Makefile",
)


def _names():
    out = []
    for pat in TARGETS:
        out += [os.path.basename(p) for p in glob.glob(os.path.join(ROOT, pat))]
    return sorted(set(out))


def test_every_entrypoint_is_documented():
    readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    missing = [n for n in _names() if n not in readme]
    assert not missing, f"README に出てこないファイル: {missing}"
