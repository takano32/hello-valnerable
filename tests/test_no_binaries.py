# -*- coding: utf-8 -*-
"""ビルド生成物（ELF）が git に入っていないことを見る。

`hello_aarch64_global` と `hello_armhf_global` を、段階を足したときに一緒にコミットして
しまった（.gitignore の漏れ）。生成物を追跡すると、リビルドのたびに差分が出て、
clone しただけで古いバイナリが付いてくる。拡張子ではなく中身（ELF マジック）で見る。
"""
import os
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _tracked():
    cp = subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True)
    if cp.returncode != 0:
        return []
    return [p for p in cp.stdout.splitlines() if p]


def test_no_tracked_elf_binaries():
    bad = []
    for rel in _tracked():
        path = os.path.join(ROOT, rel)
        try:
            with open(path, "rb") as fh:
                if fh.read(4) == b"\x7fELF":
                    bad.append(rel)
        except OSError:
            continue
    assert not bad, f"ビルド生成物が追跡されている: {bad}"


def test_gitignore_covers_built_binaries():
    """Makefile が作る名前（hello*）が .gitignore に入っているか（`make armhf` 等の生成物）。"""
    ignore = open(os.path.join(ROOT, ".gitignore"), encoding="utf-8").read().splitlines()
    entries = {l.strip() for l in ignore}
    makefile = open(os.path.join(ROOT, "Makefile"), encoding="utf-8").read()
    import re
    # 「-o hello_xxx 」の形で作られる名前を拾う
    names = set(re.findall(r"-o\s+(hello[A-Za-z0-9_]*)", makefile))
    missing = sorted(n for n in names if f"/{n}" not in entries)
    assert not missing, f".gitignore に無い生成物: {missing}"
